// agent-purchase-test-client.mjs — run with: node agent-purchase-test-client.mjs
// Exercises: admin auth creation -> signed agent purchase -> signed order lookup
//            -> fulfillment (only if FULFILLMENT_TOKEN is set)
// .mjs so `import` works even if the project's package.json is CommonJS.
//
// Fixed vs. the pasted draft:
//  1. Order lookup no longer sends a GET body (Node fetch throws:
//     "Request with GET/HEAD method cannot have body"). The signed payload
//     travels in headers instead — the server must read it from there.
//  2. The order-lookup signature now binds order_id, so a captured signature
//     can't be replayed against a different order inside the time window.
//  3. Non-JSON / error responses and missing fields fail loudly with a
//     non-zero exit code (the draft exited 0 on failure and crashed on HTML).
//  4. Requests time out instead of hanging on a cold-starting host.
//  5. Fulfillment is actually called when FULFILLMENT_TOKEN is provided;
//     the draft only printed instructions.
//
// WARNING: this client holds BOTH the admin key and the agent signing secret,
// so it can mint its own authorization — it is a smoke test only. In a real
// deployment the agent must never see ADMIN_API_KEY, or the spending cap is
// meaningless. Never paste either secret into chat; env vars only.
import crypto from "node:crypto";

const BASE = (process.env.BASE_URL || "http://localhost:3000").replace(/\/+$/, "");
const ADMIN_API_KEY = process.env.ADMIN_API_KEY;
const AGENT_SIGNING_SECRET = process.env.AGENT_SIGNING_SECRET;
const AGENT_ID = process.env.AGENT_ID || "agent_test_001";
const FULFILLMENT_TOKEN = process.env.FULFILLMENT_TOKEN || "";
const RESUME_ORDER_ID = process.env.ORDER_ID || ""; // set to skip steps 1-2 after paying
const TIMEOUT_MS = Number(process.env.TIMEOUT_MS || 30000);

if (!AGENT_SIGNING_SECRET || (!ADMIN_API_KEY && !RESUME_ORDER_ID)) {
  console.error("Set ADMIN_API_KEY and AGENT_SIGNING_SECRET env vars (same values as your .env); ORDER_ID resume needs only AGENT_SIGNING_SECRET");
  process.exit(1);
}

// Must match canonicalize() in src/server.js exactly: sorted keys, recursive.
// Server must strip `signature` before canonicalizing the received body.
function canonicalize(v) {
  if (Array.isArray(v)) return `[${v.map(canonicalize).join(",")}]`;
  if (v && typeof v === "object") {
    return `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${canonicalize(v[k])}`).join(",")}}`;
  }
  return JSON.stringify(v);
}

function sign(payload) {
  return crypto.createHmac("sha256", AGENT_SIGNING_SECRET)
    .update(canonicalize(payload)).digest("hex");
}

async function call(label, path, { method = "GET", headers = {}, body } = {}) {
  let res;
  try {
    res = await fetch(`${BASE}${path}`, {
      method,
      headers: { "content-type": "application/json", ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch (e) {
    console.error(`${label}: request failed (${e.name}: ${e.message}) — is the server up at ${BASE}?`);
    process.exit(1);
  }
  const text = await res.text();
  let data;
  try { data = JSON.parse(text); }
  catch { data = { raw: text.slice(0, 300) }; }
  console.log(`${label}:`, res.status, data);
  if (!res.ok) process.exit(1);
  return data;
}

async function lookupAndFulfill(orderId) {
  // Signed order lookup via headers — GET has no body. When the order is
  // paid, the server returns a fresh single-use fulfillment token here.
  const orderPayload = { agent_id: AGENT_ID, order_id: orderId, timestamp: Date.now() };
  const order = await call("3. order status", `/api/orders/${encodeURIComponent(orderId)}`, {
    headers: {
      "x-agent-id": AGENT_ID,
      "x-timestamp": String(orderPayload.timestamp),
      "x-signature": sign(orderPayload),
    },
  });
  const token = FULFILLMENT_TOKEN || order.fulfillment_token;
  if (token) {
    await call("4. fulfillment", `/api/fulfillment/${encodeURIComponent(token)}`);
  } else {
    console.log(`\nOrder is '${order.status}'. After checkout and the Stripe webhook, re-run with ORDER_ID=${orderId} (same AGENT_ID/secret) to fetch the token and fulfill.`);
  }
}

async function main() {
  if (RESUME_ORDER_ID) return lookupAndFulfill(RESUME_ORDER_ID);

  // 1. Admin creates an authorization for the agent ($49 cap, $490/day, 24h)
  const auth = await call("1. authorization", "/api/admin/agent-authorizations", {
    method: "POST",
    headers: { "x-admin-key": ADMIN_API_KEY },
    body: { agent_id: AGENT_ID, max_cents: 4900, daily_limit_cents: 49000, expires_hours: 24 },
  });
  if (!auth.authorization_id) {
    console.error("1. authorization: response has no authorization_id — stopping.");
    process.exit(1);
  }

  // 2. Agent signs and sends a purchase request.
  //    No amount/product in the payload: the server must derive the price
  //    from the authorization/offer record, never from the client.
  const purchasePayload = {
    agent_id: AGENT_ID,
    authorization_id: auth.authorization_id,
    request_key: crypto.randomBytes(16).toString("hex"), // idempotency key
    timestamp: Date.now(),
  };
  const purchase = await call("2. purchase", "/api/agent/purchase", {
    method: "POST",
    body: { ...purchasePayload, signature: sign(purchasePayload) },
  });
  if (!purchase.order_id) {
    console.error("2. purchase: response has no order_id — stopping.");
    process.exit(1);
  }
  if (purchase.checkout_url) {
    console.log(`   -> pay here to complete the order: ${purchase.checkout_url}`);
  }

  // 3+4. Signed order lookup; fulfills immediately if already paid.
  await lookupAndFulfill(purchase.order_id);
}

main().catch(e => { console.error("FAILED:", e); process.exit(1); });
