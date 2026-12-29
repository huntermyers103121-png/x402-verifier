// Mocked handler tests. No network, $0. Run: node --test lib/handler.test.ts
import { test } from "node:test";
import assert from "node:assert/strict";
import { handleVerifyLedger } from "./handler.ts";
import type { SettleResult } from "./x402.ts";

const BATCH = {
  batch_id: "b1",
  currency: "USD",
  entries: [
    { account: "cash", side: "debit", amount: "125.50" },
    { account: "revenue", side: "credit", amount: "125.50" },
  ],
};
const URL_ = "https://proxy.example.com/api/verify-ledger";

test("unpaid: pure x402 402, exact terms, USD Coin domain", async () => {
  let calls = 0;
  const settle = async (): Promise<SettleResult> => {
    calls += 1;
    return [false, {}];
  };
  const r = await handleVerifyLedger({ body: BATCH, paymentSignature: null, resourceUrl: URL_, settle });
  assert.equal(r.status, 402);
  const accepts = (r.body.accepts as Record<string, unknown>[])[0];
  assert.equal(accepts.amount, "500000");
  assert.equal(accepts.network, "eip155:8453");
  assert.equal((accepts.extra as Record<string, unknown>).name, "USD Coin");
  assert.equal(r.body.alternateRails, undefined);
  assert.ok((r.body.extensions as Record<string, unknown>).bazaar);
  assert.ok(r.headers["PAYMENT-REQUIRED"]);
  assert.equal(calls, 0);
});

test("empty discovery probe: 402 before body validation", async () => {
  let calls = 0;
  const settle = async (): Promise<SettleResult> => {
    calls += 1;
    return [true, {}];
  };
  const r = await handleVerifyLedger({ body: {}, paymentSignature: null, resourceUrl: URL_, settle });
  assert.equal(r.status, 402);
  assert.ok((r.body.extensions as Record<string, unknown>).bazaar);
  assert.equal(calls, 0);
});

test("invalid batch: 400, settle never called", async () => {
  let calls = 0;
  const settle = async (): Promise<SettleResult> => {
    calls += 1;
    return [true, {}];
  };
  const bad = { batch_id: "b1", entries: [{ account: "cash", side: "debit", amount: "NaN" }] };
  const r = await handleVerifyLedger({ body: bad, paymentSignature: "sig", resourceUrl: URL_, settle });
  assert.equal(r.status, 400);
  assert.equal(calls, 0);
});

test("paid: validated receipt returns audit result + PAYMENT-RESPONSE", async () => {
  const settle = async (_sig: string, audit: string): Promise<SettleResult> => [
    true,
    {
      status: "succeeded", rail: "x402", tx: "0x" + "cd".repeat(32),
      audit_sha256: audit, amount_atomic: "500000",
      payer: "0x1111111111111111111111111111111111111111", network: "eip155:8453",
    },
  ];
  const r = await handleVerifyLedger({ body: BATCH, paymentSignature: "sig", resourceUrl: URL_, settle });
  assert.equal(r.status, 200);
  assert.equal(r.body.is_balanced, true);
  assert.equal(r.body.total_debit, "125.50");
  assert.match(String(r.body.audit_sha256), /^[0-9a-f]{64}$/);
  assert.ok(r.headers["PAYMENT-RESPONSE"]);
});

test("definite rejection: 402, no paid result", async () => {
  const settle = async (): Promise<SettleResult> => [
    false, { error: "payment_verification_failed", settlement_unknown: false },
  ];
  const r = await handleVerifyLedger({ body: BATCH, paymentSignature: "sig", resourceUrl: URL_, settle });
  assert.equal(r.status, 402);
  assert.equal(r.body.audit_sha256, undefined);
});

test("ambiguity: 503 settlement_unknown freeze with key", async () => {
  const settle = async (): Promise<SettleResult> => [
    false,
    { error: "settlement_unknown", settlement_unknown: true, idempotency_key: "k".repeat(64) },
  ];
  const r = await handleVerifyLedger({ body: BATCH, paymentSignature: "sig", resourceUrl: URL_, settle });
  assert.equal(r.status, 503);
  assert.equal(r.body.settlement_unknown, true);
  assert.equal(r.body.idempotency_key, "k".repeat(64));
});

test("ticket: 402 advertises prepaid rail + audit hash when enabled", async () => {
  const ticketRail = {
    creditsUrl: "https://credits.example.com",
    redeem: async () => ({ ok: true, status: 200, redemptionId: "red_1", balanceCredits: 9 }),
  };
  const r = await handleVerifyLedger({
    body: BATCH, paymentSignature: null, resourceUrl: URL_,
    settle: async () => [false, {}], ticketRail,
  });
  assert.equal(r.status, 402);
  const rails = r.body.alternateRails as Record<string, unknown>[];
  assert.equal(rails[0].rail, "prepaid-credit-ticket");
  assert.match(String(rails[0].audit_sha256), /^[0-9a-f]{64}$/);
  assert.equal((r.body.accepts as unknown[]).length, 1);
});

test("ticket: redeem success returns result, debit bound to audit hash", async () => {
  let seenAudit = "";
  const ticketRail = {
    creditsUrl: "https://credits.example.com",
    redeem: async (_t: string, audit: string) => {
      seenAudit = audit;
      return { ok: true, status: 200, redemptionId: "red_1", balanceCredits: 9 };
    },
  };
  const r = await handleVerifyLedger({
    body: BATCH, paymentSignature: null, resourceUrl: URL_,
    settle: async () => [false, {}], ticket: "a.b.c", ticketRail,
  });
  assert.equal(r.status, 200);
  assert.equal(r.body.audit_sha256, seenAudit);
  assert.equal((r.body.settlement as Record<string, unknown>).rail, "prepaid-credit-ticket");
});

test("ticket: rail disabled fails closed 503, x402 untouched", async () => {
  const r = await handleVerifyLedger({
    body: BATCH, paymentSignature: null, resourceUrl: URL_,
    settle: async () => [false, {}], ticket: "a.b.c", ticketRail: null,
  });
  assert.equal(r.status, 503);
});

test("ticket: redeem unknown freezes 503 retry same ticket", async () => {
  const ticketRail = {
    creditsUrl: "https://credits.example.com",
    redeem: async () => ({ ok: false, status: 503, error: "redeem_unknown", unknown: true }),
  };
  const r = await handleVerifyLedger({
    body: BATCH, paymentSignature: null, resourceUrl: URL_,
    settle: async () => [false, {}], ticket: "a.b.c", ticketRail,
  });
  assert.equal(r.status, 503);
  assert.equal(r.body.retry_same_ticket, true);
});

test("ticket: invalid batch never redeems", async () => {
  let calls = 0;
  const ticketRail = {
    creditsUrl: "https://credits.example.com",
    redeem: async () => { calls += 1; return { ok: true, status: 200 }; },
  };
  const bad = { batch_id: "b1", entries: [{ account: "cash", side: "debit", amount: "NaN" }] };
  const r = await handleVerifyLedger({
    body: bad, paymentSignature: null, resourceUrl: URL_,
    settle: async () => [false, {}], ticket: "a.b.c", ticketRail,
  });
  assert.equal(r.status, 400);
  assert.equal(calls, 0);
});
