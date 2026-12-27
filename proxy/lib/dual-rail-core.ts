// LedgerProof dual-rail core — corrected logic, dependency-free, LIVE-OFF.
//
// This module contains no Stripe/Next imports and makes no network calls.
// Route handlers inject their Stripe client and durable store, and must
// route every fulfillment decision through these checks. Nothing here can
// charge a card or settle USDC; it only decides whether evidence is good
// enough to fulfill, and freezes everything ambiguous.
//
// Fixes vs. the pasted route.ts version:
//  1. audit_sha256 is computed server-side from validated entries; a
//     client-supplied audit hash is never trusted.
//  2. A cached "failed"/"processing" record is NOT a 200. Only SETTLED
//     fulfills.
//  3. Stripe intents are bound to a server-created attempt: metadata
//     attempt_id + request_hash, amount_received, currency and livemode
//     must all match before fulfillment (kills cross-batch replay).
//  4. Webhook state transitions are monotonic: a late/out-of-order
//     payment_failed can never downgrade a settled attempt; refunds and
//     disputes freeze it.
//  5. client_secret is only returned to the attempt owner presenting the
//     HMAC challenge token issued with the 402 — never to anyone who
//     merely knows a payment_intent_id.
//  6. Price is validated (integer cents, capped) and the Stripe
//     idempotency key is the attempt_id alone, so changing cards reuses
//     the same intent instead of creating a second chargeable one.

import { createHash, createHmac, timingSafeEqual } from "node:crypto";

export type AttemptStatus =
  | "CREATED"
  | "PROCESSING"
  | "SETTLED"
  | "FAILED"
  | "FROZEN";

export interface EntryLine {
  account: string;
  side: "debit" | "credit";
  amount: string; // exact decimal string, e.g. "125.50"
}

export interface VerifyBatch {
  batch_id: string;
  currency: string;
  entries: EntryLine[];
}

export interface Attempt {
  attemptId: string; // server-generated UUID, never client-supplied
  requestHash: string;
  auditSha256: string;
  rail: "x402" | "stripe";
  providerRef: string | null; // tx hash or payment_intent_id, UNIQUE in store
  status: AttemptStatus;
  amountCents: number;
  currency: string;
  livemode: boolean;
}

export interface StripeIntentLike {
  id: string;
  status: string;
  amount_received?: number;
  amount?: number;
  currency: string;
  livemode: boolean;
  metadata?: Record<string, string> | null;
  client_secret?: string | null;
}

// ---------------------------------------------------------------- price

export const MAX_PRICE_CENTS = 10_000; // $100 hard cap, matches standing caps

export function validatePriceCents(raw: unknown): number {
  const n = typeof raw === "string" ? Number(raw) : (raw as number);
  if (!Number.isInteger(n) || n < 50 || n > MAX_PRICE_CENTS) {
    throw new Error(`invalid PRICE_CENTS: ${String(raw)}`);
  }
  return n;
}

// USDC has 6 decimals, cents have 2: atomic = cents * 10^4. Derived from
// the same integer so the two rails cannot drift.
export function priceAtomicFromCents(cents: number): string {
  return String(validatePriceCents(cents) * 10_000);
}

// ------------------------------------------------- server-side audit hash

// Parse an exact decimal string into scaled BigInt units. Rejects floats,
// exponent notation, NaN/Infinity, zero and negatives — money math never
// touches JS numbers.
function parseDecimal(s: string): { units: bigint; scale: number } {
  if (typeof s !== "string" || !/^\d+(\.\d+)?$/.test(s)) {
    throw new Error(`invalid decimal amount: ${String(s)}`);
  }
  const [whole, frac = ""] = s.split(".");
  const units = BigInt(whole + frac);
  if (units <= 0n) throw new Error(`non-positive amount: ${s}`);
  return { units, scale: frac.length };
}

function formatScaled(units: bigint, scale: number): string {
  const neg = units < 0n;
  const digits = (neg ? -units : units).toString().padStart(scale + 1, "0");
  const whole = scale === 0 ? digits : digits.slice(0, -scale);
  const frac = scale === 0 ? "" : "." + digits.slice(-scale);
  return (neg ? "-" : "") + whole + frac;
}

export interface LedgerResult {
  batch_id: string;
  currency: string;
  is_balanced: boolean;
  total_debit: string;
  total_credit: string;
  delta: string;
  audit_sha256: string;
  request_hash: string;
}

// Validate + evaluate the batch on the server. The client sends entries;
// batch_id/audit_sha256 in the request body are ignored for trust
// decisions. Throws on invalid input — callers return 400 and charge
// nothing on either rail.
export function evaluateLedger(batch: VerifyBatch): LedgerResult {
  if (!batch || typeof batch.batch_id !== "string" || !batch.batch_id) {
    throw new Error("batch_id required");
  }
  if (!Array.isArray(batch.entries) || batch.entries.length < 2) {
    throw new Error("at least two entries required");
  }
  const currency = (batch.currency || "USD").toUpperCase();
  const parsed = batch.entries.map((line, i) => {
    if (!line || typeof line.account !== "string" || !line.account) {
      throw new Error(`entry ${i}: account required`);
    }
    if (line.side !== "debit" && line.side !== "credit") {
      throw new Error(`entry ${i}: side must be debit|credit`);
    }
    return { line, ...parseDecimal(line.amount) };
  });
  const scale = Math.max(...parsed.map((p) => p.scale));
  let debit = 0n;
  let credit = 0n;
  const normalized = parsed.map((p) => {
    const units = p.units * 10n ** BigInt(scale - p.scale);
    if (p.line.side === "debit") debit += units;
    else credit += units;
    return {
      account: p.line.account,
      side: p.line.side,
      amount: formatScaled(units, scale),
    };
  });
  const delta = debit - credit;
  const canonical = JSON.stringify({
    batch_id: batch.batch_id,
    currency,
    entries: normalized,
    is_balanced: delta === 0n,
    delta: formatScaled(delta, scale),
  });
  const audit = createHash("sha256").update(canonical).digest("hex");
  const requestHash = createHash("sha256")
    .update(JSON.stringify({ batch_id: batch.batch_id, currency, entries: normalized }))
    .digest("hex");
  return {
    batch_id: batch.batch_id,
    currency,
    is_balanced: delta === 0n,
    total_debit: formatScaled(debit, scale),
    total_credit: formatScaled(credit, scale),
    delta: formatScaled(delta, scale),
    audit_sha256: audit,
    request_hash: requestHash,
  };
}

// ------------------------------------------------------- challenge token
// Issued with the 402, presented back to create/resume a Stripe intent.
// Binds request hash + price + expiry so intents cannot be minted for
// arbitrary batches and a client_secret is only handed to its owner.

export function issueChallenge(
  secret: string,
  requestHash: string,
  amountCents: number,
  ttlSeconds: number,
  nowSeconds: number,
): string {
  const payload = `${requestHash}.${amountCents}.${nowSeconds + ttlSeconds}`;
  const mac = createHmac("sha256", secret).update(payload).digest("hex");
  return `${payload}.${mac}`;
}

export function verifyChallenge(
  secret: string,
  token: string,
  requestHash: string,
  amountCents: number,
  nowSeconds: number,
): boolean {
  const parts = typeof token === "string" ? token.split(".") : [];
  if (parts.length !== 4) return false;
  const [hash, cents, expiry, mac] = parts;
  if (hash !== requestHash || Number(cents) !== amountCents) return false;
  if (!Number.isInteger(Number(expiry)) || Number(expiry) < nowSeconds) return false;
  const expected = createHmac("sha256", secret)
    .update(`${hash}.${cents}.${expiry}`)
    .digest("hex");
  const a = Buffer.from(mac);
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

// --------------------------------------------------------- cache decision
// The pasted route returned 200 for ANY cached record, including the
// webhook's {status:"failed"} — a declined card unlocked the batch.
// Only SETTLED fulfills; everything else goes back through payment.

export function cacheDecision(
  cached: { status: AttemptStatus } | null | undefined,
): "fulfill" | "repay" | "wait" | "freeze" {
  if (!cached) return "repay";
  switch (cached.status) {
    case "SETTLED":
      return "fulfill";
    case "PROCESSING":
      return "wait"; // 202, reconcile via webhook/retrieve; no new intent
    case "FROZEN":
      return "freeze"; // ambiguity/refund/dispute: manual reconciliation
    default:
      return "repay"; // CREATED / FAILED: payment still owed
  }
}

// --------------------------------------------------- Stripe intent binding
// A succeeded intent fulfills ONLY the attempt it was created for.
// Every field is checked against server-side state, never client input.

export function verifyStripeIntentBinding(
  intent: StripeIntentLike,
  attempt: Attempt,
): { ok: boolean; reasons: string[] } {
  const reasons: string[] = [];
  if (attempt.rail !== "stripe") reasons.push("attempt is not a stripe attempt");
  if (attempt.providerRef && attempt.providerRef !== intent.id) {
    reasons.push("intent id does not match attempt provider_ref");
  }
  if (intent.status !== "succeeded") reasons.push(`status=${intent.status}`);
  if (intent.metadata?.attempt_id !== attempt.attemptId) {
    reasons.push("metadata.attempt_id mismatch");
  }
  if (intent.metadata?.request_hash !== attempt.requestHash) {
    reasons.push("metadata.request_hash mismatch");
  }
  const received = intent.amount_received ?? intent.amount;
  if (received !== attempt.amountCents) {
    reasons.push(`amount_received=${String(received)} != ${attempt.amountCents}`);
  }
  if (intent.currency?.toLowerCase() !== attempt.currency.toLowerCase()) {
    reasons.push("currency mismatch");
  }
  if (intent.livemode !== attempt.livemode) {
    reasons.push("livemode mismatch (test intent cannot fulfill a live attempt)");
  }
  return { ok: reasons.length === 0, reasons };
}

// Idempotency key is the attempt alone. Including the payment method (as
// pasted) makes a card change create a second chargeable intent.
export function stripeIdempotencyKey(attempt: Attempt): string {
  return `verify-ledger:${attempt.attemptId}`;
}

// Parameters for creating the intent: automatic_payment_methods only —
// never together with payment_method_types (mutually exclusive, API
// error), no redirects, metadata carries IDs/hashes only, no ledger data.
export function stripeIntentParams(attempt: Attempt): Record<string, unknown> {
  return {
    amount: attempt.amountCents,
    currency: attempt.currency.toLowerCase(),
    automatic_payment_methods: { enabled: true, allow_redirects: "never" },
    metadata: {
      attempt_id: attempt.attemptId,
      request_hash: attempt.requestHash,
      rail: "ledgerproof_dual",
    },
  };
}

// ------------------------------------------------------ webhook transitions
// Monotonic state machine. Terminal SETTLED can only move to FROZEN
// (refund/dispute); a late payment_failed never downgrades it. Unknown
// events are acknowledged but change nothing. Callers must still dedupe
// on event.id in the store and independently retrieve the intent before
// fulfilling on payment_intent.succeeded.

export function applyWebhookEvent(
  current: AttemptStatus,
  eventType: string,
): AttemptStatus {
  switch (eventType) {
    case "payment_intent.succeeded":
      return current === "FROZEN" ? "FROZEN" : "SETTLED";
    case "payment_intent.processing":
      return current === "CREATED" || current === "FAILED"
        ? "PROCESSING"
        : current;
    case "payment_intent.payment_failed":
    case "payment_intent.canceled":
      return current === "SETTLED" || current === "FROZEN"
        ? current
        : "FAILED";
    case "charge.refunded":
    case "charge.dispute.created":
      return "FROZEN";
    default:
      return current;
  }
}

// ------------------------------------------------------------ x402 shape
// accepts[] stays purely x402 v2 spec, byte-compatible with the live
// Python server. Stripe is advertised OUTSIDE accepts[] so strict x402
// clients and PayAI discovery never see a foreign object. No
// PaymentIntent exists yet at 402 time — the client exchanges the
// challenge token for one, rate-limited by the route.

export function build402Body(args: {
  resourceUrl: string;
  payTo: string;
  usdcAsset: string;
  amountCents: number;
  challengeToken: string;
  stripeMode: "live" | "test" | "off";
}): Record<string, unknown> {
  const body: Record<string, unknown> = {
    x402Version: 2,
    error: "Payment Required",
    resource: {
      url: args.resourceUrl,
      description:
        "Pay-per-call accounting verification: submit a journal batch, " +
        "receive a deterministic trial-balance audit proof",
      mimeType: "application/json",
      serviceName: "LedgerProof x402 Verifier",
      tags: ["accounting", "audit", "ledger", "trial-balance", "x402"],
    },
    accepts: [
      {
        scheme: "exact",
        network: "eip155:8453",
        amount: priceAtomicFromCents(args.amountCents),
        asset: args.usdcAsset,
        payTo: args.payTo,
        maxTimeoutSeconds: 60,
        // Base USDC EIP-712 domain name is "USD Coin", not "USDC".
        extra: { name: "USD Coin", version: "2" },
      },
    ],
    extensions: {
      bazaar: {
        info: {
          input: {
            type: "http",
            method: "POST",
            bodyType: "json",
            body: {
              batch_id: "2026-12-26-journal-001",
              currency: "USD",
              entries: [
                { account: "cash", side: "debit", amount: "125.50" },
                { account: "revenue", side: "credit", amount: "125.50" },
              ],
            },
          },
          output: {
            type: "json",
            example: {
              batch_id: "2026-12-26-journal-001",
              currency: "USD",
              is_balanced: true,
              total_debit: "125.50",
              total_credit: "125.50",
              delta: "0.00",
              audit_sha256: "<sha256 of canonical batch>",
              verified_at: "2026-12-26T00:00:00+00:00",
            },
          },
        },
        schema: {
          $schema: "https://json-schema.org/draft/2020-12/schema",
          type: "object",
          required: ["input"],
          properties: {
            input: {
              type: "object",
              required: ["type", "method", "bodyType", "body"],
              properties: {
                type: { type: "string", const: "http" },
                method: { type: "string", const: "POST" },
                bodyType: { type: "string", const: "json" },
                body: {
                  type: "object",
                  required: ["batch_id", "entries"],
                  properties: {
                    batch_id: { type: "string" },
                    currency: { type: "string" },
                    entries: {
                      type: "array",
                      minItems: 2,
                      items: {
                        type: "object",
                        required: ["account", "side", "amount"],
                        properties: {
                          account: { type: "string" },
                          side: { type: "string", enum: ["debit", "credit"] },
                          amount: { type: "string" },
                        },
                      },
                    },
                  },
                },
              },
            },
            output: {
              type: "object",
              required: ["type"],
              properties: {
                type: { type: "string" },
                example: { type: "object" },
              },
            },
          },
        },
      },
    },
  };
  if (args.stripeMode !== "off") {
    body.alternateRails = [
      {
        rail: "stripe",
        mode: args.stripeMode,
        amount: args.amountCents,
        currency: "usd",
        create_intent_url: "/api/verify-ledger/stripe-intent",
        challenge_token: args.challengeToken,
      },
    ];
  }
  return body;
}
