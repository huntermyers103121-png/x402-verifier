#!/usr/bin/env python3
"""
Debit-card approval system — one file, Python standard library only.

What this does (the only legitimate way a debit card gets "approved"):
  Buyer enters card in Stripe's Payment Element (raw card numbers never touch
  this server) -> Stripe routes it to the card network -> the ISSUING BANK
  approves or declines -> this server marks PAID only after a signature-
  verified Stripe webhook AND amount/currency match. Browser success alone
  is never proof of payment.

No code can force an issuer to approve a card with no funds, a wrong CVC,
a fraud block, etc. Anyone selling that is selling fraud.

Env (secret storage / Render env only — never in chat, never in code):
  STRIPE_SECRET_KEY       sk_live_... or rk_live_... (or sk_test_... to test)
  STRIPE_PUBLISHABLE_KEY  pk_live_... (or pk_test_...)
  STRIPE_WEBHOOK_SECRET   whsec_...   (for POST /webhook)
  PRICE_CENTS             frozen price in cents, default 500 ($5.00)
  PRODUCT_NAME            default "LedgerProof Verification Calls - 10 Pack"
  CARD_LIVE_ENABLED       must be "true" before a LIVE key can charge.
                          Test keys work without it. Default: off.
  PORT                    default 10000
  DB_PATH                 default ./card_orders.sqlite3

Run:            python3 debit_card_approval.py
Self-test:      python3 debit_card_approval.py --self-test   ($0, no network)
Step 1 verify:  GET  /verify   (read-only, creates nothing, moves no money)
Step 2 charge:  buyer opens GET /, enters debit card, clicks Pay.
                The buyer's click is the approval to charge the exact
                frozen PRICE_CENTS shown on the page.
Webhook:        point Stripe Dashboard -> Developers -> Webhooks at
                https://YOUR-HOST/webhook
                events: payment_intent.succeeded, payment_intent.payment_failed,
                        payment_intent.canceled
"""
import hashlib, hmac, json, os, re, sqlite3, sys, time, urllib.parse, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SECRET = os.environ.get("STRIPE_SECRET_KEY", "")
PUBLISHABLE = os.environ.get("STRIPE_PUBLISHABLE_KEY", "")
WEBHOOK_SECRET = os.environ.get("STRIPE_WEBHOOK_SECRET", "")
PRICE_CENTS = int(os.environ.get("PRICE_CENTS", "500"))
PRODUCT = os.environ.get("PRODUCT_NAME", "LedgerProof Verification Calls - 10 Pack")
CURRENCY = "usd"
LIVE_ENABLED = os.environ.get("CARD_LIVE_ENABLED", "").lower() == "true"
DB_PATH = os.environ.get("DB_PATH", "./card_orders.sqlite3")
IS_LIVE_KEY = SECRET.startswith(("sk_live_", "rk_live_"))

# ---------- storage: orders + webhook dedupe, PAID is terminal ----------
def db():
    c = sqlite3.connect(DB_PATH)
    c.execute("CREATE TABLE IF NOT EXISTS orders(payment_intent_id TEXT PRIMARY KEY,"
              "amount_cents INTEGER, currency TEXT, status TEXT, updated_at INTEGER)")
    c.execute("CREATE TABLE IF NOT EXISTS events(event_id TEXT PRIMARY KEY, seen_at INTEGER)")
    return c

RANK = {"CREATED": 0, "FAILED": 1, "CANCELED": 1, "PAID": 2}  # PAID never downgrades

def record_status(pi_id, amount, currency, status):
    with db() as c:
        row = c.execute("SELECT status FROM orders WHERE payment_intent_id=?", (pi_id,)).fetchone()
        if row and RANK.get(row[0], 0) > RANK.get(status, 0):
            return row[0]  # out-of-order failure cannot undo a settled payment
        c.execute("INSERT INTO orders VALUES(?,?,?,?,?) ON CONFLICT(payment_intent_id) "
                  "DO UPDATE SET status=excluded.status, updated_at=excluded.updated_at",
                  (pi_id, amount, currency, status, int(time.time())))
        return status

def seen_event(event_id):
    with db() as c:
        cur = c.execute("INSERT OR IGNORE INTO events VALUES(?,?)", (event_id, int(time.time())))
        return cur.rowcount == 0

# ---------- Stripe REST (no SDK needed) ----------
def stripe_call(method, path, form=None, idempotency_key=None):
    data = urllib.parse.urlencode(form or {}).encode() if form is not None else None
    req = urllib.request.Request("https://api.stripe.com" + path, data=data, method=method)
    req.add_header("Authorization", "Bearer " + SECRET)
    if data is not None:
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
    if idempotency_key:
        req.add_header("Idempotency-Key", idempotency_key)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")

def readiness():
    """Step 1: verify only. PASS/FAIL lines, no secrets, no money moves."""
    checks = {
        "secret_key_present": bool(SECRET),
        "publishable_key_present": bool(PUBLISHABLE),
        "webhook_secret_present": bool(WEBHOOK_SECRET),
        "key_modes_match": bool(SECRET and PUBLISHABLE) and IS_LIVE_KEY == PUBLISHABLE.startswith("pk_live_"),
        "price_valid": PRICE_CENTS >= 50,
        "live_gate": (LIVE_ENABLED if IS_LIVE_KEY else True),
    }
    account = {}
    if SECRET:
        code, acct = stripe_call("GET", "/v1/account")
        checks["stripe_account_reachable"] = code == 200
        checks["charges_enabled"] = bool(acct.get("charges_enabled"))
        checks["payouts_enabled"] = bool(acct.get("payouts_enabled"))
        account = {"id": acct.get("id"), "business_type": acct.get("business_type")}
    ready = all(checks.values())
    return {"step": 1, "money_moved": 0, "mode": "live" if IS_LIVE_KEY else "test",
            "price_cents": PRICE_CENTS, "currency": CURRENCY, "checks": checks,
            "account": account, "verdict": "READY_TO_CHARGE" if ready else "STOP_DO_NOT_CHARGE"}

def create_intent(idempotency_key):
    """Step 2a: create the PaymentIntent. Amount is frozen server-side;
    the client can never name its own price. No money moves until the
    buyer confirms with their card in the browser."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{8,128}", idempotency_key or ""):
        return 400, {"error": "valid Idempotency-Key header required"}
    r = readiness()
    if r["verdict"] != "READY_TO_CHARGE":
        return 503, {"error": "not ready", "checks": r["checks"]}
    form = {
        "amount": PRICE_CENTS, "currency": CURRENCY,
        "payment_method_types[0]": "card",           # debit + credit cards
        "capture_method": "automatic",
        "payment_method_options[card][request_three_d_secure]": "automatic",
        "description": PRODUCT,
        "metadata[product]": PRODUCT,
        "metadata[price_cents]": PRICE_CENTS,
    }
    code, pi = stripe_call("POST", "/v1/payment_intents", form, idempotency_key)
    if code != 200:
        return 502, {"error": "stripe_error", "detail": pi.get("error", {}).get("message", "unknown")}
    record_status(pi["id"], PRICE_CENTS, CURRENCY, "CREATED")
    return 200, {"client_secret": pi["client_secret"], "payment_intent_id": pi["id"],
                 "amount_cents": PRICE_CENTS, "currency": CURRENCY}

STATUS_MAP = {"succeeded": "APPROVED_AND_PAID", "processing": "PROCESSING",
              "requires_action": "AUTHENTICATION_REQUIRED",
              "requires_payment_method": "DECLINED_OR_INCOMPLETE",
              "requires_confirmation": "NOT_CONFIRMED", "canceled": "CANCELED"}

def intent_status(pi_id):
    """Server-side read-back. This, plus the webhook, is the truth —
    never the browser's claim."""
    if not re.fullmatch(r"pi_[A-Za-z0-9_]+", pi_id or ""):
        return 400, {"error": "bad payment_intent id"}
    code, pi = stripe_call("GET", "/v1/payment_intents/" + pi_id)
    if code != 200:
        return 502, {"error": "stripe_error"}
    match = pi.get("amount") == PRICE_CENTS and pi.get("currency") == CURRENCY
    return 200, {"payment_intent_id": pi_id, "stripe_status": pi.get("status"),
                 "verdict": STATUS_MAP.get(pi.get("status"), "UNKNOWN") if match else "AMOUNT_MISMATCH_FREEZE",
                 "amount_cents": pi.get("amount"), "currency": pi.get("currency"),
                 "livemode": pi.get("livemode")}

# ---------- webhook: the only path to PAID ----------
def verify_webhook(payload: bytes, sig_header: str, secret: str, tolerance=300):
    try:
        parts = dict(p.split("=", 1) for p in sig_header.split(",") if "=" in p)
        ts, sig = int(parts["t"]), parts["v1"]
    except Exception:
        return False
    if abs(time.time() - ts) > tolerance:
        return False
    expected = hmac.new(secret.encode(), str(ts).encode() + b"." + payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig)

def handle_webhook(payload: bytes, sig_header: str):
    if not WEBHOOK_SECRET or not verify_webhook(payload, sig_header, WEBHOOK_SECRET):
        return 400, {"error": "bad signature"}
    event = json.loads(payload)
    if seen_event(event["id"]):
        return 200, {"received": True, "duplicate": True}
    pi = event.get("data", {}).get("object", {})
    if event["type"] in ("payment_intent.succeeded", "payment_intent.payment_failed",
                         "payment_intent.canceled"):
        if pi.get("amount") != PRICE_CENTS or pi.get("currency") != CURRENCY:
            return 200, {"received": True, "frozen": "amount/currency mismatch - reconcile manually"}
        status = {"payment_intent.succeeded": "PAID",
                  "payment_intent.payment_failed": "FAILED",
                  "payment_intent.canceled": "CANCELED"}[event["type"]]
        final = record_status(pi["id"], pi["amount"], pi["currency"], status)
        return 200, {"received": True, "status": final}
    return 200, {"received": True, "ignored": event["type"]}

# ---------- buyer page: Stripe.js collects the card, issuer decides ----------
PAGE = """<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Pay by debit card</title><script src="https://js.stripe.com/v3/"></script>
<style>body{font-family:system-ui;max-width:440px;margin:40px auto;padding:0 16px}
button{width:100%;padding:14px;font-size:17px;margin-top:16px}#msg{margin-top:14px}</style></head>
<body><h2 id="title"></h2><p id="price"></p>
<form id="pay-form"><div id="payment-element"></div>
<button id="pay-btn">Pay</button><div id="msg"></div></form>
<script>
let stripe, elements;
const msg = t => document.getElementById('msg').textContent = t;
async function init(){
  const cfg = await (await fetch('/config')).json();
  document.getElementById('title').textContent = cfg.product;
  document.getElementById('price').textContent =
    'Total: $' + (cfg.amount_cents/100).toFixed(2) + ' USD - debit or credit card';
  stripe = Stripe(cfg.publishable_key);
  elements = stripe.elements({mode:'payment', amount:cfg.amount_cents,
    currency:cfg.currency, paymentMethodTypes:['card']});
  elements.create('payment').mount('#payment-element');
  const q = new URLSearchParams(location.search);
  if (q.get('payment_intent')) showStatus(q.get('payment_intent'));
}
async function showStatus(pi){
  const s = await (await fetch('/status?payment_intent=' + pi)).json();
  msg('Result: ' + s.verdict + ' (' + s.stripe_status + ')');
}
document.getElementById('pay-form').addEventListener('submit', async e => {
  e.preventDefault();
  const btn = document.getElementById('pay-btn'); btn.disabled = true; msg('Contacting your bank...');
  const {error: submitError} = await elements.submit();
  if (submitError) { msg(submitError.message); btn.disabled = false; return; }
  const key = crypto.randomUUID();
  const res = await fetch('/create-payment-intent', {method:'POST',
    headers:{'Idempotency-Key': key}});
  const data = await res.json();
  if (!res.ok) { msg('Could not start payment: ' + (data.error||res.status)); btn.disabled=false; return; }
  const {error, paymentIntent} = await stripe.confirmPayment({elements,
    clientSecret: data.client_secret, redirect:'if_required',
    confirmParams:{return_url: location.origin + '/?payment_intent=' + data.payment_intent_id}});
  if (error) { msg('Declined / not approved: ' + error.message); btn.disabled = false; }
  else { showStatus(paymentIntent.id); }
});
init();
</script></body></html>"""

_hits = {}
def rate_limited(ip):
    now, window = time.time(), _hits.setdefault(ip, [])
    window[:] = [t for t in window if now - t < 60]
    window.append(now)
    return len(window) > 10

class Handler(BaseHTTPRequestHandler):
    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        if u.path == "/":
            body = PAGE.encode()
            self.send_response(200); self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body))); self.end_headers()
            self.wfile.write(body)
        elif u.path == "/health":
            self._json(200, {"ok": True, "mode": "live" if IS_LIVE_KEY else "test"})
        elif u.path == "/config":
            self._json(200, {"publishable_key": PUBLISHABLE, "amount_cents": PRICE_CENTS,
                             "currency": CURRENCY, "product": PRODUCT})
        elif u.path == "/verify":
            self._json(200, readiness())
        elif u.path == "/status":
            q = urllib.parse.parse_qs(u.query)
            code, obj = intent_status((q.get("payment_intent") or [""])[0])
            self._json(code, obj)
        else:
            self._json(404, {"error": "not found"})
    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        payload = self.rfile.read(length) if length else b""
        if self.path == "/create-payment-intent":
            if rate_limited(self.client_address[0]):
                return self._json(429, {"error": "rate limited"})
            code, obj = create_intent(self.headers.get("Idempotency-Key", ""))
            self._json(code, obj)
        elif self.path == "/webhook":
            code, obj = handle_webhook(payload, self.headers.get("Stripe-Signature", ""))
            self._json(code, obj)
        else:
            self._json(404, {"error": "not found"})
    def log_message(self, *a):  # never log headers/bodies: no card data, no secrets
        sys.stderr.write("%s %s\n" % (self.command, self.path))

def self_test():
    global DB_PATH, WEBHOOK_SECRET
    DB_PATH, WEBHOOK_SECRET = "/tmp/card_selftest.sqlite3", "whsec_test"
    if os.path.exists(DB_PATH): os.remove(DB_PATH)
    payload = json.dumps({"id": "evt_1", "type": "payment_intent.succeeded",
        "data": {"object": {"id": "pi_test1", "amount": PRICE_CENTS, "currency": "usd"}}}).encode()
    ts = int(time.time())
    sig = hmac.new(b"whsec_test", str(ts).encode() + b"." + payload, hashlib.sha256).hexdigest()
    assert verify_webhook(payload, f"t={ts},v1={sig}", "whsec_test"), "valid sig rejected"
    assert not verify_webhook(payload + b"x", f"t={ts},v1={sig}", "whsec_test"), "tamper accepted"
    code, out = handle_webhook(payload, f"t={ts},v1={sig}")
    assert code == 200 and out["status"] == "PAID", out
    code, out = handle_webhook(payload, f"t={ts},v1={sig}")
    assert out.get("duplicate"), "dedupe failed"
    assert record_status("pi_test1", PRICE_CENTS, "usd", "FAILED") == "PAID", "PAID downgraded"
    assert STATUS_MAP["succeeded"] == "APPROVED_AND_PAID"
    assert STATUS_MAP["requires_payment_method"] == "DECLINED_OR_INCOMPLETE"
    print("SELF-TEST PASS: webhook signature, tamper rejection, dedupe, "
          "PAID-never-downgrades, status mapping. $0 moved, no network.")

if __name__ == "__main__":
    if "--self-test" in sys.argv:
        self_test()
    else:
        port = int(os.environ.get("PORT", "10000"))
        print(f"listening on :{port} mode={'live' if IS_LIVE_KEY else 'test'} "
              f"price_cents={PRICE_CENTS} live_enabled={LIVE_ENABLED}")
        ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
