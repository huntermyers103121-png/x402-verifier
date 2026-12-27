// Dependency-free route logic for POST /api/verify-ledger.
// The Next.js route is a thin wrapper; tests inject a fake settle().
//
// Flow: validate + evaluate the ledger server-side (400, nothing charged,
// on bad input) -> no PAYMENT-SIGNATURE: pure x402 v2 402 challenge ->
// signature present: proxy settles via the Python sidecar and the paid
// result is returned only on a validated receipt. Ambiguity freezes as
// 503 settlement_unknown; the payer must never be asked to re-sign.

import { build402Body, evaluateLedger, type VerifyBatch } from "./dual-rail-core.ts";
import type { SettleResult } from "./x402.ts";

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
}): Promise<HandlerResult> {
  let result;
  try {
    result = evaluateLedger(validateBatchShape(args.body));
  } catch (err) {
    return {
      status: 400,
      body: { error: "invalid_batch", details: err instanceof Error ? err.message : "invalid" },
      headers: {},
    };
  }

  if (!args.paymentSignature) {
    const challenge = build402Body({
      resourceUrl: args.resourceUrl,
      payTo: PAY_TO,
      usdcAsset: USDC_ASSET,
      amountCents: PRICE_CENTS,
      challengeToken: "",
      stripeMode: "off", // Stripe rail not wired in this deployment
    });
    return {
      status: 402,
      body: challenge,
      headers: {
        "PAYMENT-REQUIRED": Buffer.from(JSON.stringify(challenge)).toString("base64"),
      },
    };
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
