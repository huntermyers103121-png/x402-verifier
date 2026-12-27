// lib/x402.ts — corrected proxy variant (live-off build, mocked tests).
//
// The Next.js app holds NO relayer key and never settles on-chain itself.
// It forwards the payer's x402 v2 PAYMENT-SIGNATURE header to the Python
// sidecar, which owns exact-terms validation, attempt binding, and the
// facilitator verify -> settle sequence (PayAI). This module's job is to
// refuse to grant service on anything less than a fully validated receipt,
// and to freeze (settlement_unknown) whenever the outcome is ambiguous.
//
// Route using this must run on the Node.js runtime:
//   export const runtime = "nodejs";
//
// Env (server-only, never NEXT_PUBLIC_*):
//   X402_SIDECAR_URL       https://... (http allowed only for localhost)
//   X402_SIDECAR_TOKEN     >= 32 chars, shared secret with the sidecar
//   X402_PAY_TO_ADDRESS    expected recipient, checked on every receipt
//   X402_AMOUNT_ATOMIC     expected amount, default "500000" ($0.50)
//   X402_SIDECAR_TIMEOUT_MS default 30000, clamped 1000..120000
//
// $0 moved by this file alone: it only talks to the sidecar, and the
// sidecar ships with live settlement disabled.

import { createHash } from "node:crypto";

export type SettleResult = [boolean, Record<string, unknown>];

export interface X402ProxyConfig {
  sidecarUrl: string;
  token: string;
  expectedAmountAtomic: string;
  expectedPayTo?: string;
  timeoutMs: number;
  fetchImpl?: typeof fetch;
}

const AUDIT_RE = /^[0-9a-fA-F]{64}$/;
const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const TX_RE = /^0x[0-9a-fA-F]{64}$/;
const ERROR_CODE_RE = /^[a-z0-9_]{1,80}$/;
const MAX_SIGNATURE_HEADER_CHARS = 16_384;
const MAX_RESPONSE_CHARS = 65_536;
const NETWORK = "eip155:8453";

function isLocalhost(hostname: string): boolean {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "::1";
}

/** Validate config once, loudly, without echoing secret values. */
export function loadX402ProxyConfig(
  env: Record<string, string | undefined> = process.env,
): X402ProxyConfig {
  const rawUrl = env.X402_SIDECAR_URL?.trim();
  if (!rawUrl) throw new Error("X402_SIDECAR_URL is not set");
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new Error("X402_SIDECAR_URL is not a valid URL");
  }
  // The token and the payer's bearer signature travel on this hop.
  if (url.protocol !== "https:" && !(url.protocol === "http:" && isLocalhost(url.hostname))) {
    throw new Error("X402_SIDECAR_URL must be https (http only for localhost)");
  }
  const token = env.X402_SIDECAR_TOKEN ?? "";
  if (token.length < 32) throw new Error("X402_SIDECAR_TOKEN must be at least 32 characters");
  const amount = (env.X402_AMOUNT_ATOMIC ?? "500000").trim();
  if (!/^[1-9][0-9]*$/.test(amount)) throw new Error("X402_AMOUNT_ATOMIC must be a positive integer string");
  const payTo = env.X402_PAY_TO_ADDRESS?.trim();
  if (payTo !== undefined && payTo !== "" && !ADDRESS_RE.test(payTo)) {
    throw new Error("X402_PAY_TO_ADDRESS is not an EVM address");
  }
  const timeoutRaw = Number(env.X402_SIDECAR_TIMEOUT_MS ?? 30_000);
  const timeoutMs = Number.isFinite(timeoutRaw)
    ? Math.min(120_000, Math.max(1_000, Math.trunc(timeoutRaw)))
    : 30_000;
  return {
    sidecarUrl: rawUrl.replace(/\/+$/, ""),
    token,
    expectedAmountAtomic: amount,
    expectedPayTo: payTo ? payTo.toLowerCase() : undefined,
    timeoutMs,
  };
}

/**
 * Idempotency key is bound to this exact payment proof + this exact audit.
 * Retrying the same call reuses the key (sidecar replays the stored
 * receipt); a fresh signature for the same audit is a different key and
 * must never be minted after an ambiguous outcome.
 */
export function deriveIdempotencyKey(sigHeader: string, auditSha256: string): string {
  return createHash("sha256")
    .update(sigHeader.trim())
    .update("\n")
    .update(auditSha256.toLowerCase())
    .digest("hex");
}

/** Light shape check only; the sidecar is authoritative on exact terms. */
function looksLikeX402V2(sigHeader: string): boolean {
  if (typeof sigHeader !== "string") return false;
  const trimmed = sigHeader.trim();
  if (trimmed.length < 16 || trimmed.length > MAX_SIGNATURE_HEADER_CHARS) return false;
  if (!/^[A-Za-z0-9+/=_-]+$/.test(trimmed)) return false;
  try {
    const decoded = Buffer.from(trimmed, "base64").toString("utf8");
    const payload = JSON.parse(decoded) as Record<string, unknown>;
    if (payload === null || typeof payload !== "object") return false;
    if (payload.x402Version !== 2) return false;
    const inner = payload.payload as Record<string, unknown> | undefined;
    if (!inner || typeof inner !== "object") return false;
    if (typeof inner.signature !== "string") return false;
    const auth = inner.authorization as Record<string, unknown> | undefined;
    return !!auth && typeof auth === "object" && typeof auth.from === "string";
  } catch {
    return false;
  }
}

function unknown(idempotencyKey: string, error = "settlement_unknown"): SettleResult {
  return [false, {
    error,
    settlement_unknown: true,
    idempotency_key: idempotencyKey,
    reconcile: "same_idempotency_key_only",
  }];
}

function definite(error: string, extra: Record<string, unknown> = {}): SettleResult {
  return [false, { error, settlement_unknown: false, ...extra }];
}

/** A 200 is not success. Every receipt field must match what we asked for. */
function validateReceipt(
  body: Record<string, unknown>,
  audit: string,
  idempotencyKey: string,
  config: X402ProxyConfig,
): boolean {
  if (body.status !== "succeeded") return false;
  if (body.rail !== "x402") return false;
  if (typeof body.tx !== "string" || !TX_RE.test(body.tx)) return false;
  if (typeof body.audit_sha256 !== "string" || body.audit_sha256.toLowerCase() !== audit) return false;
  if (String(body.amount_atomic ?? "") !== config.expectedAmountAtomic) return false;
  if (body.network !== NETWORK) return false;
  if (typeof body.payer !== "string" || !ADDRESS_RE.test(body.payer)) return false;
  if (body.idempotency_key !== idempotencyKey) return false;
  if (config.expectedPayTo) {
    if (typeof body.pay_to !== "string" || body.pay_to.toLowerCase() !== config.expectedPayTo) return false;
  }
  return true;
}

async function callSidecar(
  config: X402ProxyConfig,
  path: string,
  init: RequestInit,
  idempotencyKey: string,
  audit: string,
): Promise<SettleResult> {
  const fetchImpl = config.fetchImpl ?? fetch;
  let res: Response;
  try {
    res = await fetchImpl(`${config.sidecarUrl}${path}`, {
      ...init,
      headers: {
        "content-type": "application/json",
        "x-sidecar-token": config.token,
        ...(init.headers as Record<string, string> | undefined),
      },
      signal: AbortSignal.timeout(config.timeoutMs),
    });
  } catch {
    // Timeout or network failure: the sidecar may have settled already.
    // Freeze. Never retry with a fresh signature; reconcile this key.
    return unknown(idempotencyKey);
  }

  let text: string;
  try {
    text = await res.text();
  } catch {
    return unknown(idempotencyKey);
  }
  if (text.length > MAX_RESPONSE_CHARS) return unknown(idempotencyKey, "sidecar_response_too_large");

  let body: Record<string, unknown>;
  try {
    const parsed = JSON.parse(text) as unknown;
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("shape");
    body = parsed as Record<string, unknown>;
  } catch {
    // Unparseable answer. On a 5xx/200 money may have moved; on a 4xx the
    // sidecar rejected the call before settling.
    return res.status >= 500 || res.status === 200
      ? unknown(idempotencyKey, "sidecar_bad_json")
      : definite("sidecar_rejected");
  }

  if (res.status === 200) {
    if (!validateReceipt(body, audit, idempotencyKey, config)) {
      // Claimed success we cannot verify against this audit/amount/payee.
      return unknown(idempotencyKey, "receipt_mismatch");
    }
    return [true, {
      status: "succeeded",
      rail: "x402",
      tx: body.tx,
      audit_sha256: audit,
      amount_atomic: config.expectedAmountAtomic,
      payer: body.payer,
      pay_to: body.pay_to,
      network: NETWORK,
      idempotency_key: idempotencyKey,
    }];
  }

  const code = typeof body.error === "string" && ERROR_CODE_RE.test(body.error)
    ? body.error
    : "sidecar_rejected";

  // The sidecar explicitly classifying its own failure as "nothing settled"
  // is honored for rejection-class statuses only.
  if (
    body.settlement_unknown === false &&
    [400, 401, 402, 403, 404, 409, 502, 503].includes(res.status)
  ) {
    return definite(code, {
      idempotency_key: idempotencyKey,
      ...(body.retryable_same_key === true ? { retryable_same_key: true } : {}),
    });
  }

  // 409 in-progress/frozen, 429, 5xx, or anything unclassified: ambiguous.
  return unknown(idempotencyKey, code === "sidecar_rejected" ? "settlement_unknown" : code);
}

export async function settleX402(
  sigHeader: string,
  audit: string,
  config: X402ProxyConfig = loadX402ProxyConfig(),
): Promise<SettleResult> {
  if (typeof audit !== "string" || !AUDIT_RE.test(audit)) {
    return definite("bad_audit_sha256");
  }
  const normalizedAudit = audit.toLowerCase();
  if (!looksLikeX402V2(sigHeader)) {
    return definite("bad_payment_payload");
  }
  const idempotencyKey = deriveIdempotencyKey(sigHeader, normalizedAudit);
  return callSidecar(config, "/settle", {
    method: "POST",
    headers: { "idempotency-key": idempotencyKey },
    body: JSON.stringify({
      signature: sigHeader.trim(),
      audit_sha256: normalizedAudit,
      idempotency_key: idempotencyKey,
    }),
  }, idempotencyKey, normalizedAudit);
}

/** Read-only reconciliation for a frozen attempt. Never re-settles. */
export async function reconcileX402(
  idempotencyKey: string,
  audit: string,
  config: X402ProxyConfig = loadX402ProxyConfig(),
): Promise<SettleResult> {
  if (!/^[0-9a-f]{64}$/.test(idempotencyKey)) return definite("bad_idempotency_key");
  if (typeof audit !== "string" || !AUDIT_RE.test(audit)) return definite("bad_audit_sha256");
  return callSidecar(
    config,
    `/settle/${idempotencyKey}`,
    { method: "GET" },
    idempotencyKey,
    audit.toLowerCase(),
  );
}
