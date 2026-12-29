// Dependency-free route logic for POST /api/verify-ledger.
// The Next.js route is a thin wrapper; tests inject a fake settle().
//
// Flow: validate + evaluate the ledger server-side (400, nothing charged,
// on bad input) -> no PAYMENT-SIGNATURE: pure x402 v2 402 challenge ->
// signature present: proxy settles via the Python sidecar and the paid
// result is returned only on a validated receipt. Ambiguity freezes as
// 503 settlement_unknown; the payer must never be asked to re-sign.

import { build402Body, evaluateLedger, type VerifyBatch } from "./dual-rail-core.ts";
export interface StripeRail { redeem(args: { batch: VerifyBatch; stripeIntentId: unknown; challengeToken: unknown }): Promise<{ status: number; body: Record<string, unknown> }>; beginAttempt(requestHash: string, auditSha256: string): { challengeToken: string; attemptId: string } | null | undefined; }
import type { SettleResult } from "./x402.ts";
import type { TicketRail } from "./ticket-rail.ts";

export const PAY_TO = "0xFc005cd87526Cf0EB058F64eCB4E8c37E7c10e55";
export const USDC_ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const PRICE_CENTS = 50; // $0.50, matches PRICE_ATOMIC=500000

export interface HandlerResult {
  status: number;
  body: Record<string, unknown>;
  headers: Record<string, string>;
}

export type SettleFn = (sigHeader: string, audit: string) => Promise<SettleResult>;

function validateBatchShape(body: unknown): VerifyBatch {
  if (body === null || typeof body !== "object" || Array.isArray(body)) {
    throw new Error("JSON object body required");
  }
  const b = body as Record<string, unknown>;
  if (typeof b.batch_id !== "string" || b.batch_id.length < 1 || b.batch_id.length > 128) {
    throw new Error("batch_id must be 1..128 chars");
  }
  if (b.currency !== undefined && (typeof b.currency !== "string" || b.currency.length > 10)) {
    throw new Error("currency invalid");
  }
  if (!Array.isArray(b.entries) || b.entries.length < 2 || b.entries.length > 1000) {
    throw new Error("entries must be 2..1000 lines");
  }
  for (const [i, line] of b.entries.entries()) {
    if (line === null || typeof line !== "object") throw new Error(`entry ${i} invalid`);
    const l = line as Record<string, unknown>;
    if (typeof l.account !== "string" || l.account.length < 1 || l.account.length > 64) {
      throw new Error(`entry ${i}: account must be 1..64 chars`);
    }
    if (typeof l.amount !== "string" || l.amount.length > 32) {
      throw new Error(`entry ${i}: amount must be a decimal string`);
    }
  }
  return {
    batch_id: b.batch_id,
    currency: typeof b.currency === "string" ? b.currency : "USD",
    entries: b.entries as VerifyBatch["entries"],
  };
}

export async function handleVerifyLedger(args: {
  body: unknown;
  paymentSignature: string | null;
  resourceUrl: string;
  settle: SettleFn;
  now?: () => Date;
  // Present only when the Stripe rail config is fully ready (fail-closed
  // when a Stripe rail is wired in). Absent/null => byte-identical x402-only 402.
  stripeRail?: StripeRail | null;
  // Pattern B prepaid-credit ticket (Authorization: Bearer <ticket>).
  // Present only when TICKET_RAIL_ENABLED + scoped redeem token are set.
  ticket?: string | null;
  ticketRail?: TicketRail | null;
}): Promise<HandlerResult> {
  let batch: VerifyBatch | null = null;
  let result: ReturnType<typeof evaluateLedger> | null = null;
  let validationError: unknown = null;
  try {
    batch = validateBatchShape(args.body);
    result = evaluateLedger(batch);
  } catch (err) {
    validationError = err;
  }
  const bodyObj =
    args.body !== null && typeof args.body === "object" && !Array.isArray(args.body)
      ? (args.body as Record<string, unknown>)
      : {};
  const hasStripeFields =
    bodyObj.stripe_intent_id !== undefined || bodyObj.challenge_token !== undefined;
  // Discovery probes must reach the 402 before body validation. A signed
  // payment or Stripe redemption still validates first, so nothing can be
  // charged for an invalid batch.
  if (validationError && (args.paymentSignature || hasStripeFields || args.ticket)) {
    return {
      status: 400,
      body: {
        error: "invalid_batch",
        details: validationError instanceof Error ? validationError.message : "invalid",
      },
      headers: {},
    };
  }

  // PAYMENT-SIGNATURE wins over any Stripe fields in the body: a signed
  // x402 payment is unambiguous and must never be misrouted.
  if (!args.paymentSignature) {
    if (args.ticket) {
      if (!args.ticketRail) {
        return { status: 503, body: { error: "rail_unavailable" }, headers: {} };
      }
      if (!result) {
        return { status: 400, body: { error: "invalid_batch" }, headers: {} };
      }
      const redeemed = await args.ticketRail.redeem(args.ticket, result.audit_sha256);
      if (!redeemed.ok) {
        return {
          status: redeemed.unknown ? 503 : redeemed.status === 402 ? 402 : 403,
          body: {
            error: redeemed.error ?? "ticket_redeem_failed",
            ...(redeemed.unknown ? { settlement_unknown: true, retry_same_ticket: true } : {}),
          },
          headers: {},
        };
      }
      return {
        status: 200,
        body: {
          batch_id: result.batch_id,
          currency: result.currency,
          is_balanced: result.is_balanced,
          total_debit: result.total_debit,
          total_credit: result.total_credit,
          delta: result.delta,
          audit_sha256: result.audit_sha256,
          verified_at: (args.now ?? (() => new Date()))().toISOString(),
          settlement: {
            success: true,
            rail: "prepaid-credit-ticket",
            redemption_id: redeemed.redemptionId,
            credits_spent: 1,
            balance_credits: redeemed.balanceCredits,
            already_redeemed: redeemed.alreadyRedeemed === true,
          },
        },
        headers: {},
      };
    }
    const hasIntent = bodyObj.stripe_intent_id !== undefined;
    const hasToken = bodyObj.challenge_token !== undefined;
    if (hasIntent || hasToken) {
      if (!hasIntent || !hasToken) {
        return {
          status: 400,
          body: { error: "stripe_redemption_requires_intent_and_challenge" },
          headers: {},
        };
      }
      if (!args.stripeRail) {
        return { status: 503, body: { error: "rail_unavailable" }, headers: {} };
      }
      const redeemed = await args.stripeRail.redeem({
        batch: batch as VerifyBatch,
        stripeIntentId: bodyObj.stripe_intent_id,
        challengeToken: bodyObj.challenge_token,
      });
      return { status: redeemed.status, body: redeemed.body, headers: {} };
    }

    // Unpaid probe: pure x402 accepts[] always. Stripe is advertised
    // outside accepts[] only when the rail is ready, with a fresh attempt
    // + challenge token. No PaymentIntent exists yet at this point.
    const begun = result
      ? args.stripeRail?.beginAttempt(result.request_hash, result.audit_sha256)
      : undefined;
    const challenge = build402Body({
      resourceUrl: args.resourceUrl,
      payTo: PAY_TO,
      usdcAsset: USDC_ASSET,
      amountCents: PRICE_CENTS,
      challengeToken: begun?.challengeToken ?? "",
      stripeMode: begun ? "live" : "off",
    });
    if (begun && Array.isArray(challenge.alternateRails)) {
      const rail = challenge.alternateRails[0] as Record<string, unknown>;
      rail.attempt_id = begun.attemptId;
      rail.stripe_pay_url = "/stripe-pay";
    }
    if (args.ticketRail && result) {
      const rails = Array.isArray(challenge.alternateRails)
        ? challenge.alternateRails
        : [];
      rails.push({
        rail: "prepaid-credit-ticket",
        scope: "verify-ledger:1",
        credits: 1,
        audit_sha256: result.audit_sha256,
        challenge_url: `${args.ticketRail.creditsUrl}/v1/tickets/challenge`,
        exchange_url: `${args.ticketRail.creditsUrl}/v1/tickets/exchange`,
        redeem: "Re-POST this batch with Authorization: Bearer <ticket>",
      });
      challenge.alternateRails = rails;
    }
    return {
      status: 402,
      body: challenge,
      headers: {
        "PAYMENT-REQUIRED": Buffer.from(JSON.stringify(challenge)).toString("base64"),
      },
    };
  }

  if (!result) {
    return { status: 400, body: { error: "invalid_batch" }, headers: {} };
  }
  const [ok, receipt] = await args.settle(args.paymentSignature, result.audit_sha256);
  if (!ok) {
    const unknown = receipt.settlement_unknown === true;
    return {
      status: unknown || receipt.retryable_same_key === true ? 503 : 402,
      body: {
        error: typeof receipt.error === "string" ? receipt.error : "payment_failed",
        settlement_unknown: unknown,
        ...(typeof receipt.idempotency_key === "string"
          ? { idempotency_key: receipt.idempotency_key }
          : {}),
        ...(receipt.retryable_same_key === true ? { retryable_same_key: true } : {}),
      },
      headers: {},
    };
  }

  const settlement = {
    success: true,
    transaction: receipt.tx,
    payer: receipt.payer,
    amount: receipt.amount_atomic,
    network: receipt.network,
  };
  return {
    status: 200,
    body: {
      batch_id: result.batch_id,
      currency: result.currency,
      is_balanced: result.is_balanced,
      total_debit: result.total_debit,
      total_credit: result.total_credit,
      delta: result.delta,
      audit_sha256: result.audit_sha256,
      verified_at: (args.now ?? (() => new Date()))().toISOString(),
      settlement,
    },
    headers: {
      "PAYMENT-RESPONSE": Buffer.from(JSON.stringify(settlement)).toString("base64"),
    },
  };
}
