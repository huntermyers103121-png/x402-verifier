// agent-purchase-server.mjs — matching server for agent-purchase-test-client.mjs
// Node >= 22.5, standard library only (node:http + node:sqlite). No npm install.
//
//   ADMIN_API_KEY=... AGENT_SIGNING_SECRET=... node agent-purchase-server.mjs
//
// Routes:
//   GET  /health
//   POST /api/admin/agent-authorizations            (x-admin-key)
//   POST /api/admin/agent-authorizations/:id/revoke (x-admin-key)
//   POST /api/agent/purchase                        (HMAC-signed body)
//   GET  /api/orders/:id                            (HMAC-signed headers)
//   GET  /api/fulfillment/:token                    (single-use, paid orders only)
//   POST /api/stripe/webhook                        (Stripe-signed, raw body)
//
// Money rules baked in:
//  - Price is frozen server-side (OFFER_PRICE_CENTS, default 4900 = $49).
//    The client never sends an amount; it cannot change price or deliverable.
//  - A purchase only creates a Stripe Checkout Session. Nothing is "paid"
//    until a signature-verified webhook says payment_status=paid with the
//    exact amount/currency/order. The success page claims nothing.
//  - Live keys (sk_live_/rk_live_) refuse to create sessions unless
//    LIVE_CHECKOUT_ENABLED=true is set as a separate, explicit step.
//  - No Stripe key configured -> 503, no fake checkout_url, $0 moved.
//  - Fulfillment tokens are stored only as SHA-256 hashes, issued to the
//    signed agent via order lookup after payment, and redeem exactly once.
//  - Secrets come from env only. Never paste them into chat or code.
//
// Env:
//   PORT (3000)  HOST (0.0.0.0)  DB_PATH (./agent-purchase.sqlite)
//   ADMIN_API_KEY (required)  AGENT_SIGNING_SECRET (required)
//   OFFER_PRICE_CENTS (4900)  OFFER_NAME ("Agent Payment Audit")
//   STRIPE_SECRET_KEY  STRIPE_WEBHOOK_SECRET  LIVE_CHECKOUT_ENABLED (false)
//   PUBLIC_BASE_URL (for Stripe success/cancel URLs; required with Stripe)
import http from "node:http";
import crypto from "node:crypto";
import { DatabaseSync } from "node:sqlite";

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || "0.0.0.0";
const DB_PATH = process.env.DB_PATH || "./agent-purchase.sqlite";
const ADMIN_API_KEY = process.env.ADMIN_API_KEY || "";
const AGENT_SIGNING_SECRET = process.env.AGENT_SIGNING_SECRET || "";
const OFFER_PRICE_CENTS = Number(process.env.OFFER_PRICE_CENTS || 4900);
const OFFER_NAME = process.env.OFFER_NAME || "Agent Payment Audit";
const STRIPE_SECRET_KEY = process.env.STRIPE_SECRET_KEY || "";
const STRIPE_WEBHOOK_SECRET = process.env.STRIPE_WEBHOOK_SECRET || "";
const LIVE_CHECKOUT_ENABLED = process.env.LIVE_CHECKOUT_ENABLED === "true";
const PUBLIC_BASE_URL = (process.env.PUBLIC_BASE_URL || process.env.RENDER_EXTERNAL_URL || "").replace(/\/+$/, "");
// Test-only override so a local stub can stand in for Stripe. Default is real.
const STRIPE_API_BASE = (process.env.STRIPE_API_BASE || "https://api.stripe.com").replace(/\/+$/, "");
const SIG_WINDOW_MS = 5 * 60 * 1000;

if (!ADMIN_API_KEY || !AGENT_SIGNING_SECRET) {
  console.error("ADMIN_API_KEY and AGENT_SIGNING_SECRET env vars are required");
  process.exit(1);
}
if (!Number.isInteger(OFFER_PRICE_CENTS) || OFFER_PRICE_CENTS <= 0) {
  console.error("OFFER_PRICE_CENTS must be a positive integer (cents)");
  process.exit(1);
}
const stripeMode = !STRIPE_SECRET_KEY ? "none"
  : /^(sk|rk)_test_/.test(STRIPE_SECRET_KEY) ? "test"
  : /^(sk|rk)_live_/.test(STRIPE_SECRET_KEY) ? "live" : "unknown";

// ---------- storage ----------
const db = new DatabaseSync(DB_PATH);
db.exec(`
  PRAGMA journal_mode=WAL;
  CREATE TABLE IF NOT EXISTS authorizations (
    id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, max_cents INTEGER NOT NULL,
    daily_limit_cents INTEGER NOT NULL, expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL, revoked_at INTEGER);
  CREATE TABLE IF NOT EXISTS orders (
    id TEXT PRIMARY KEY, authorization_id TEXT NOT NULL, agent_id TEXT NOT NULL,
    request_key TEXT NOT NULL UNIQUE, payload_hash TEXT NOT NULL,
    amount_cents INTEGER NOT NULL, currency TEXT NOT NULL DEFAULT 'usd',
    status TEXT NOT NULL, stripe_session_id TEXT UNIQUE,
    stripe_payment_intent TEXT, checkout_url TEXT,
    fulfillment_token_hash TEXT, paid_at INTEGER, fulfilled_at INTEGER,
    created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS webhook_events (
    id TEXT PRIMARY KEY, type TEXT NOT NULL, processed_at INTEGER NOT NULL);
`);

// Serialize money-touching handlers so limit checks + inserts can't race
// across the awaited Stripe call. Single-process server by design.
let chain = Promise.resolve();
const serialized = fn => (chain = chain.then(fn, fn));

// ---------- helpers ----------
export function canonicalize(v) {
  if (Array.isArray(v)) return `[${v.map(canonicalize).join(",")}]`;
  if (v && typeof v === "object") {
    return `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${canonicalize(v[k])}`).join(",")}}`;
  }
  return JSON.stringify(v);
}
const sha256 = s => crypto.createHash("sha256").update(s).digest("hex");
const hmac = (secret, s) => crypto.createHmac("sha256", secret).update(s).digest("hex");
function safeEqual(a, b) {
  return crypto.timingSafeEqual(Buffer.from(sha256(String(a))), Buffer.from(sha256(String(b))));
}
function verifyAgentSignature(payload, signature) {
  if (typeof signature !== "string" || !/^[0-9a-f]{64}$/.test(signature)) return false;
  return safeEqual(signature, hmac(AGENT_SIGNING_SECRET, canonicalize(payload)));
}
const fresh = ts => Number.isInteger(ts) && Math.abs(Date.now() - ts) <= SIG_WINDOW_MS;
const id = prefix => `${prefix}_${crypto.randomBytes(12).toString("hex")}`;

function send(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { "content-type": "application/json", "content-length": Buffer.byteLength(body) });
  res.end(body);
}
function readBody(req, limit = 65536) {
  return new Promise((resolve, reject) => {
    const chunks = []; let size = 0;
    req.on("data", c => { size += c.length; if (size > limit) reject(new Error("body_too_large")); else chunks.push(c); });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}
async function readJson(req) {
  const raw = await readBody(req);
  if (!raw.length) return {};
  return JSON.parse(raw.toString("utf8")); // throws -> 400
}

// crude per-IP rate limit: 120 req/min
const hits = new Map();
function rateLimited(ip) {
  const now = Date.now(), list = (hits.get(ip) || []).filter(t => now - t < 60000);
  list.push(now); hits.set(ip, list);
  return list.length > 120;
}

// ---------- Stripe ----------
async function createCheckoutSession(order) {
  const form = new URLSearchParams({
    mode: "payment",
    success_url: `${PUBLIC_BASE_URL}/checkout/success?order_id=${order.id}`,
    cancel_url: `${PUBLIC_BASE_URL}/checkout/cancel?order_id=${order.id}`,
    client_reference_id: order.id,
    "line_items[0][quantity]": "1",
    "line_items[0][price_data][currency]": order.currency,
    "line_items[0][price_data][unit_amount]": String(order.amount_cents),
    "line_items[0][price_data][product_data][name]": OFFER_NAME,
    "metadata[order_id]": order.id,
    "metadata[agent_id]": order.agent_id,
    "metadata[authorization_id]": order.authorization_id,
    expires_at: String(Math.floor(Date.now() / 1000) + 1800),
  });
  const res = await fetch(`${STRIPE_API_BASE}/v1/checkout/sessions`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${STRIPE_SECRET_KEY}`,
      "content-type": "application/x-www-form-urlencoded",
      "idempotency-key": order.id, // retry with same request_key = same session
    },
    body: form,
    signal: AbortSignal.timeout(30000),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.id || !data.url) {
    throw new Error(`stripe_session_failed:${res.status}:${data?.error?.code || "unknown"}`);
  }
  return data;
}

function checkoutGate() {
  if (!STRIPE_SECRET_KEY || !STRIPE_WEBHOOK_SECRET) return "stripe_not_configured";
  if (!PUBLIC_BASE_URL) return "public_base_url_not_configured";
  if (stripeMode === "unknown") return "stripe_key_unrecognized";
  if (stripeMode === "live" && !LIVE_CHECKOUT_ENABLED) return "live_checkout_disabled";
  return null;
}

// ---------- handlers ----------
async function createAuthorization(req, res) {
  if (!safeEqual(req.headers["x-admin-key"] || "", ADMIN_API_KEY)) return send(res, 401, { error: "bad_admin_key" });
  const b = await readJson(req);
  const { agent_id, max_cents, daily_limit_cents, expires_hours } = b;
  if (typeof agent_id !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(agent_id)
    || !Number.isInteger(max_cents) || max_cents <= 0
    || !Number.isInteger(daily_limit_cents) || daily_limit_cents <= 0
    || !Number.isFinite(expires_hours) || expires_hours <= 0 || expires_hours > 720) {
    return send(res, 400, { error: "invalid_authorization_fields" });
  }
  const now = Date.now();
  const auth = {
    authorization_id: id("auth"), agent_id, max_cents, daily_limit_cents,
    expires_at: now + Math.round(expires_hours * 3600000),
  };
  db.prepare(`INSERT INTO authorizations VALUES (?,?,?,?,?,?,NULL)`)
    .run(auth.authorization_id, agent_id, max_cents, daily_limit_cents, auth.expires_at, now);
  return send(res, 201, auth);
}

function revokeAuthorization(req, res, authId) {
  if (!safeEqual(req.headers["x-admin-key"] || "", ADMIN_API_KEY)) return send(res, 401, { error: "bad_admin_key" });
  const r = db.prepare(`UPDATE authorizations SET revoked_at=? WHERE id=? AND revoked_at IS NULL`)
    .run(Date.now(), authId);
  return r.changes ? send(res, 200, { revoked: authId }) : send(res, 404, { error: "authorization_not_found_or_revoked" });
}

async function purchase(req, res) {
  const b = await readJson(req);
  const { signature, ...payload } = b;
  const { agent_id, authorization_id, request_key, timestamp } = payload;
  if (typeof agent_id !== "string" || typeof authorization_id !== "string"
    || typeof request_key !== "string" || !/^[A-Za-z0-9_-]{8,128}$/.test(request_key)) {
    return send(res, 400, { error: "invalid_purchase_fields" });
  }
  if (!fresh(timestamp)) return send(res, 401, { error: "stale_or_invalid_timestamp" });
  if (!verifyAgentSignature(payload, signature)) return send(res, 401, { error: "bad_signature" });

  const payloadHash = sha256(canonicalize({ agent_id, authorization_id, request_key }));
  const existing = db.prepare(`SELECT * FROM orders WHERE request_key=?`).get(request_key);
  if (existing) {
    if (existing.payload_hash !== payloadHash) return send(res, 409, { error: "request_key_conflict" });
    if (existing.checkout_url) return send(res, 200, orderView(existing)); // idempotent replay
    // Session creation previously failed/timed out: resume with the same
    // Stripe idempotency key rather than creating a second order.
    return finishCheckout(res, existing);
  }

  const auth = db.prepare(`SELECT * FROM authorizations WHERE id=?`).get(authorization_id);
  if (!auth || auth.agent_id !== agent_id) return send(res, 403, { error: "authorization_not_found_for_agent" });
  if (auth.revoked_at) return send(res, 403, { error: "authorization_revoked" });
  if (auth.expires_at <= Date.now()) return send(res, 403, { error: "authorization_expired" });
  if (OFFER_PRICE_CENTS > auth.max_cents) return send(res, 403, { error: "price_exceeds_authorization_max", price_cents: OFFER_PRICE_CENTS, max_cents: auth.max_cents });

  const since = Date.now() - 86400000;
  const spent = db.prepare(
    `SELECT COALESCE(SUM(amount_cents),0) AS total FROM orders
     WHERE authorization_id=? AND created_at>=?
       AND status IN ('creating_checkout','pending_payment','paid','fulfilled')`
  ).get(authorization_id, since).total;
  if (spent + OFFER_PRICE_CENTS > auth.daily_limit_cents) {
    return send(res, 403, { error: "daily_limit_exceeded", spent_cents_24h: spent, daily_limit_cents: auth.daily_limit_cents });
  }

  const gate = checkoutGate();
  if (gate) return send(res, 503, { error: gate, money_moved: 0 });

  const now = Date.now();
  const order = {
    id: id("ord"), authorization_id, agent_id, request_key,
    amount_cents: OFFER_PRICE_CENTS, currency: "usd", status: "creating_checkout",
  };
  db.prepare(`INSERT INTO orders
    (id,authorization_id,agent_id,request_key,payload_hash,amount_cents,currency,status,created_at,updated_at)
    VALUES (?,?,?,?,?,?,?,?,?,?)`)
    .run(order.id, authorization_id, agent_id, request_key, payloadHash,
      order.amount_cents, order.currency, order.status, now, now);
  return finishCheckout(res, order);
}

async function finishCheckout(res, order) {
  const gate = checkoutGate();
  if (gate) return send(res, 503, { error: gate, order_id: order.id, money_moved: 0 });
  try {
    const session = await createCheckoutSession(order);
    db.prepare(`UPDATE orders SET status='pending_payment', stripe_session_id=?, checkout_url=?, updated_at=? WHERE id=?`)
      .run(session.id, session.url, Date.now(), order.id);
    const saved = db.prepare(`SELECT * FROM orders WHERE id=?`).get(order.id);
    return send(res, 201, orderView(saved));
  } catch (e) {
    // Order stays 'creating_checkout' so the same request_key can resume;
    // it still counts against the daily limit until it expires/fails out.
    return send(res, 502, { error: "checkout_creation_failed", detail: e.message, order_id: order.id, money_moved: 0 });
  }
}

function orderView(o) {
  return {
    order_id: o.id, agent_id: o.agent_id, authorization_id: o.authorization_id,
    amount_cents: o.amount_cents, currency: o.currency, status: o.status,
    checkout_url: o.checkout_url || undefined,
  };
}

function getOrder(req, res, orderId) {
  const agent_id = req.headers["x-agent-id"];
  const timestamp = Number(req.headers["x-timestamp"]);
  const signature = req.headers["x-signature"];
  if (!fresh(timestamp)) return send(res, 401, { error: "stale_or_invalid_timestamp" });
  if (!verifyAgentSignature({ agent_id, order_id: orderId, timestamp }, signature)) {
    return send(res, 401, { error: "bad_signature" });
  }
  const order = db.prepare(`SELECT * FROM orders WHERE id=?`).get(orderId);
  if (!order || order.agent_id !== agent_id) return send(res, 404, { error: "order_not_found" });
  const view = orderView(order);
  if (order.status === "paid") {
    // Issue a fresh single-use token to the signed agent; only its hash is kept.
    const token = crypto.randomBytes(32).toString("hex");
    db.prepare(`UPDATE orders SET fulfillment_token_hash=?, updated_at=? WHERE id=?`)
      .run(sha256(token), Date.now(), order.id);
    view.fulfillment_token = token;
  }
  return send(res, 200, view);
}

function fulfillment(req, res, token) {
  if (!/^[0-9a-f]{64}$/.test(token)) return send(res, 404, { error: "fulfillment_token_not_found" });
  const order = db.prepare(`SELECT * FROM orders WHERE fulfillment_token_hash=?`).get(sha256(token));
  if (!order) return send(res, 404, { error: "fulfillment_token_not_found" });
  if (order.status === "fulfilled") return send(res, 410, { error: "already_fulfilled", order_id: order.id });
  if (order.status !== "paid") return send(res, 402, { error: "payment_not_verified", status: order.status, order_id: order.id });
  const r = db.prepare(
    `UPDATE orders SET status='fulfilled', fulfilled_at=?, updated_at=? WHERE id=? AND status='paid'`
  ).run(Date.now(), Date.now(), order.id);
  if (!r.changes) return send(res, 409, { error: "fulfillment_conflict", order_id: order.id });
  return send(res, 200, {
    fulfilled: true, order_id: order.id, amount_cents: order.amount_cents, currency: order.currency,
    deliverable: {
      type: "agent_payment_audit",
      instructions: "Reply to your Stripe receipt email with your endpoint/repo and what to audit. Never send secrets, keys, or seed phrases.",
    },
  });
}

function verifyStripeSignature(raw, header) {
  if (!STRIPE_WEBHOOK_SECRET || typeof header !== "string") return false;
  const parts = Object.fromEntries(header.split(",").map(p => p.split("=").map(s => s.trim())));
  const t = Number(parts.t);
  if (!Number.isInteger(t) || Math.abs(Date.now() / 1000 - t) > 300 || !parts.v1) return false;
  const expected = hmac(STRIPE_WEBHOOK_SECRET, `${t}.${raw.toString("utf8")}`);
  return safeEqual(parts.v1, expected);
}

async function stripeWebhook(req, res) {
  const raw = await readBody(req, 262144);
  if (!verifyStripeSignature(raw, req.headers["stripe-signature"])) {
    return send(res, 400, { error: "bad_webhook_signature" });
  }
  let event;
  try { event = JSON.parse(raw.toString("utf8")); } catch { return send(res, 400, { error: "invalid_json" }); }
  if (!event.id || !event.type) return send(res, 400, { error: "invalid_event" });
  const seen = db.prepare(`SELECT id FROM webhook_events WHERE id=?`).get(event.id);
  if (seen) return send(res, 200, { received: true, duplicate: true });

  const obj = event.data?.object || {};
  const now = Date.now();
  if (event.type === "checkout.session.completed" || event.type === "checkout.session.async_payment_succeeded") {
    const orderId = obj.metadata?.order_id || obj.client_reference_id;
    const order = orderId && db.prepare(`SELECT * FROM orders WHERE id=?`).get(orderId);
    if (order && obj.payment_status === "paid") {
      if (obj.amount_total !== order.amount_cents || obj.currency !== order.currency) {
        return send(res, 400, { error: "amount_mismatch_not_credited", order_id: order.id });
      }
      db.prepare(`UPDATE orders SET status='paid', paid_at=?, stripe_payment_intent=?, updated_at=?
                  WHERE id=? AND status IN ('creating_checkout','pending_payment')`)
        .run(now, typeof obj.payment_intent === "string" ? obj.payment_intent : null, now, order.id);
    }
  } else if (event.type === "checkout.session.expired") {
    const orderId = obj.metadata?.order_id || obj.client_reference_id;
    if (orderId) db.prepare(`UPDATE orders SET status='expired', updated_at=? WHERE id=? AND status IN ('creating_checkout','pending_payment')`).run(now, orderId);
  } else if (event.type === "charge.refunded" && typeof obj.payment_intent === "string") {
    db.prepare(`UPDATE orders SET status=CASE WHEN status='fulfilled' THEN 'refunded_after_fulfillment' ELSE 'refunded' END,
                updated_at=? WHERE stripe_payment_intent=?`).run(now, obj.payment_intent);
  }
  db.prepare(`INSERT INTO webhook_events VALUES (?,?,?)`).run(event.id, event.type, now);
  return send(res, 200, { received: true });
}

// ---------- router ----------
const server = http.createServer((req, res) => {
  (async () => {
    const url = new URL(req.url, "http://localhost");
    const path = url.pathname;
    if (rateLimited(req.socket.remoteAddress || "?")) return send(res, 429, { error: "rate_limited" });

    if (req.method === "GET" && path === "/health") {
      return send(res, 200, {
        ok: true, offer: OFFER_NAME, price_cents: OFFER_PRICE_CENTS, currency: "usd",
        stripe_mode: stripeMode, checkout_gate: checkoutGate(),
        live_checkout_enabled: LIVE_CHECKOUT_ENABLED, money_moved_by_server: 0,
      });
    }
    if (req.method === "GET" && (path === "/checkout/success" || path === "/checkout/cancel")) {
      res.writeHead(200, { "content-type": "text/html" });
      return res.end(path.endsWith("success")
        ? "<h1>Checkout submitted</h1><p>Payment is confirmed by webhook; check your order status.</p>"
        : "<h1>Checkout cancelled</h1><p>No payment was taken.</p>");
    }
    if (req.method === "POST" && path === "/api/admin/agent-authorizations") return createAuthorization(req, res);
    const revoke = path.match(/^\/api\/admin\/agent-authorizations\/([^/]+)\/revoke$/);
    if (req.method === "POST" && revoke) return revokeAuthorization(req, res, decodeURIComponent(revoke[1]));
    if (req.method === "POST" && path === "/api/agent/purchase") return serialized(() => purchase(req, res));
    const order = path.match(/^\/api\/orders\/([^/]+)$/);
    if (req.method === "GET" && order) return getOrder(req, res, decodeURIComponent(order[1]));
    const fulfill = path.match(/^\/api\/fulfillment\/([^/]+)$/);
    if (req.method === "GET" && fulfill) return serialized(() => fulfillment(req, res, decodeURIComponent(fulfill[1])));
    if (req.method === "POST" && path === "/api/stripe/webhook") return serialized(() => stripeWebhook(req, res));
    return send(res, 404, { error: "not_found" });
  })().catch(e => {
    if (e instanceof SyntaxError) return send(res, 400, { error: "invalid_json" });
    if (e.message === "body_too_large") return send(res, 413, { error: "body_too_large" });
    console.error(e);
    if (!res.headersSent) send(res, 500, { error: "internal_error" });
  });
});

server.listen(PORT, HOST, () => {
  console.log(`agent-purchase-server on http://${HOST}:${PORT} offer=$${(OFFER_PRICE_CENTS / 100).toFixed(2)} stripe=${stripeMode} gate=${checkoutGate() || "open"}`);
});
