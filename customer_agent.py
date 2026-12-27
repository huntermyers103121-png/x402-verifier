#!/usr/bin/env python3
"""customer_agent.py - corrected x402 customer agent for LedgerProof.

This is the CUSTOMER's side: whoever runs it funds it with their own
wallet and pays the merchant (LedgerProof x402 Verifier) $0.50 USDC per
verified journal batch on Base. It is a one-shot agent, not a loop:
each run verifies first, then - only with --execute and an exact typed
approval phrase - makes at most ONE payment.

What was fixed vs the pasted agent.py:
- Talks to the real endpoint: POST /v1/verify-ledger, payment in the
  PAYMENT-SIGNATURE header echoing resource+extensions (Bazaar). (The
  server's /settle route is a token-gated internal sidecar for the
  LedgerProof proxy, not a customer endpoint.)
- Reads the actual x402 v2 challenge fields (amount/payTo/asset), not
  auth["to"]/auth["value"], which do not exist in the challenge.
- No polling loop buying the same thing every 10 seconds.
- Daily cap is persistent on disk (restart does not reset it), with a
  hard ceiling. Per-transaction amount must equal the exact price.
- No LLM in the payment path and no auto-approve: deterministic policy
  only. An LLM may decide WHAT to verify; it never authorizes payment.
- Verification and sending are split. Step 1 moves $0 and only earns
  eligibility to request approval. Step 2 needs the exact phrase.
- Ambiguous outcomes (timeout, 409, 503, 5xx after signing) FREEZE the
  agent: no further payments until a human reconciles and clears it.

Usage:
  python3 customer_agent.py                 # Step 1 verify only, $0
  python3 customer_agent.py --batch b.json  # verify with your batch
  AGENT_PRIVATE_KEY=0x... python3 customer_agent.py --execute
  python3 customer_agent.py --status
  python3 customer_agent.py --clear-freeze  # after reconciliation only
  python3 customer_agent.py --self-test     # offline policy tests, $0

Execute mode needs: pip install eth-account
The private key stays on the customer's machine: env var or hidden
prompt, never a CLI argument, never sent anywhere. Only an EIP-712
signature leaves the process. No ETH needed: the facilitator submits
the EIP-3009 transfer.
"""
import argparse
import base64
import getpass
import json
import os
import pathlib
import secrets
import sys
import time
import urllib.error
import urllib.request
from datetime import date, datetime, timezone

BASE = os.environ.get("TARGET_URL", "https://x402-verifier-wuq0.onrender.com").rstrip("/")
ENDPOINT = BASE + "/v1/verify-ledger"
RPC_URL = os.environ.get("BASE_RPC_URL", "https://mainnet.base.org")

# Exact expected terms. Any deviation = STOP, $0 moved.
EXPECTED = {
    "scheme": "exact",
    "network": "eip155:8453",
    "amount": "500000",  # 0.50 USDC, 6 decimals
    "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",  # native Base USDC
    "payTo": "0xFc005cd87526Cf0EB058F64eCB4E8c37E7c10e55",
}
PRICE_ATOMIC = int(EXPECTED["amount"])
MAX_PER_DAY = int(os.environ.get("MAX_PER_DAY_ATOMIC", "5000000"))  # $5.00
HARD_DAILY_CEILING = 100_000_000  # $100; config above this is refused
STATE_FILE = pathlib.Path(
    os.environ.get("AGENT_STATE_FILE", "~/.ledgerproof-customer-agent.json")
).expanduser()

SAMPLE_BATCH = {
    "batch_id": f"agent-{int(time.time())}",
    "currency": "USD",
    "entries": [
        {"account": "cash", "side": "debit", "amount": "0.50"},
        {"account": "revenue", "side": "credit", "amount": "0.50"},
    ],
}


# ---------------------------------------------------------------- state
def load_state() -> dict:
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text())
        except Exception:
            print(f"STOP: state file {STATE_FILE} is unreadable/corrupt. "
                  "Refusing to guess spend history. $0 moved.")
            sys.exit(1)
    return {"date": None, "spent_atomic": 0, "freeze": None, "payments": []}


def save_state(state: dict) -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2))
    tmp.replace(STATE_FILE)


def today_spent(state: dict) -> int:
    today = date.today().isoformat()
    if state.get("date") != today:
        state["date"] = today
        state["spent_atomic"] = 0
    return state["spent_atomic"]


def freeze(state: dict, reason: str, batch_id: str) -> None:
    state["freeze"] = {
        "reason": reason,
        "batch_id": batch_id,
        "at": datetime.now(timezone.utc).isoformat(),
    }
    save_state(state)
    print(f"FROZEN: {reason}")
    print("No further payments until this is reconciled and cleared with "
          "--clear-freeze. Do NOT simply re-run: the payment may have settled.")


# ---------------------------------------------------------------- http
def http(method: str, url: str, body=None, headers=None, timeout=60):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("User-Agent", "ledgerproof-customer-agent/1.0")
    if body is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read().decode()


def usdc_balance(address: str) -> int:
    data = "0x70a08231" + address[2:].lower().rjust(64, "0")
    payload = {"jsonrpc": "2.0", "id": 1, "method": "eth_call",
               "params": [{"to": EXPECTED["asset"], "data": data}, "latest"]}
    req = urllib.request.Request(RPC_URL, data=json.dumps(payload).encode())
    req.add_header("Content-Type", "application/json")
    req.add_header("User-Agent", "curl/8.0")
    with urllib.request.urlopen(req, timeout=30) as r:
        return int(json.loads(r.read())["result"], 16)


# ---------------------------------------------------------------- step 1
def validate_challenge(offer: dict) -> list:
    """Return list of (check, ok, detail). Pure function, unit-testable."""
    checks = []
    accepts = offer.get("accepts") or []
    checks.append(("challenge has accepts", bool(accepts), f"{len(accepts)} offer(s)"))
    if not accepts:
        return checks
    acc = accepts[0]
    for field, want in EXPECTED.items():
        got = str(acc.get(field, ""))
        ok = got.lower() == want.lower() if field in ("asset", "payTo") else got == want
        checks.append((f"{field} == {want}", ok, f"got {got!r}"))
    checks.append(("x402Version == 2", offer.get("x402Version") == 2,
                   f"got {offer.get('x402Version')!r}"))
    checks.append(("bazaar extension present",
                   "bazaar" in (offer.get("extensions") or {}), ""))
    checks.append(("resource url is the endpoint",
                   (offer.get("resource") or {}).get("url") == ENDPOINT,
                   f"got {(offer.get('resource') or {}).get('url')!r}"))
    return checks


def step1_verify(batch: dict):
    """No-money verification. Returns (offer, acc) or exits nonzero."""
    print("STEP 1 - verify (no money moves)")
    code, _, text = http("GET", BASE + "/ready")
    try:
        ready = json.loads(text)
    except Exception:
        ready = {}
    ok = code == 200 and ready.get("ready") is True
    print(f"  [{'PASS' if ok else 'FAIL'}] server /ready ready:true "
          f"(facilitator {ready.get('facilitator_host')})")
    if not ok:
        print(f"STOP: server not ready ({code}: {text[:200]}). $0 moved.")
        sys.exit(1)

    code, _, text = http("POST", ENDPOINT, batch)
    if code != 402:
        print(f"STOP: unpaid call returned {code}, expected 402: {text[:300]}. $0 moved.")
        sys.exit(1)
    offer = json.loads(text)
    failed = 0
    for name, passed, detail in validate_challenge(offer):
        print(f"  [{'PASS' if passed else 'FAIL'}] {name} {detail}".rstrip())
        failed += 0 if passed else 1
    if failed:
        print(f"STOP: {failed} challenge check(s) failed. $0 moved.")
        sys.exit(1)
    print("STEP 1 PASS - READY_TO_REQUEST_APPROVAL (eligibility only, "
          "not permission to send). $0 moved.")
    return offer, offer["accepts"][0]


def dummy_probe(batch: dict, offer: dict, acc: dict) -> None:
    """Prove facilitator verify is reachable with an invalid signature ($0)."""
    dummy = {"x402Version": 2, "resource": offer["resource"], "accepted": acc,
             "extensions": offer.get("extensions", {}),
             "payload": {"signature": "0x" + "00" * 65,
                         "authorization": {
                             "from": "0x0000000000000000000000000000000000000001",
                             "to": acc["payTo"], "value": acc["amount"],
                             "validAfter": "0", "validBefore": "9999999999",
                             "nonce": "0x" + "11" * 32}}}
    hdr = base64.b64encode(json.dumps(dummy).encode()).decode()
    code, _, text = http("POST", ENDPOINT, batch, {"PAYMENT-SIGNATURE": hdr})
    if not (code == 402 and "payment_verification_failed" in text):
        print(f"STOP: facilitator verify not proven reachable "
              f"({code}: {text[:200]}). $0 moved.")
        sys.exit(1)
    print("  [PASS] facilitator verify reachable (dummy signature rejected). "
          "Gate evidence only, not settlement evidence.")


# ---------------------------------------------------------------- step 2
def step2_execute(batch: dict, offer: dict, acc: dict, state: dict) -> int:
    print("STEP 2 - send (separate approval required)")
    if state.get("freeze"):
        print(f"STOP: agent is FROZEN ({state['freeze']}). Reconcile first. $0 moved.")
        return 1
    if MAX_PER_DAY > HARD_DAILY_CEILING:
        print(f"STOP: MAX_PER_DAY_ATOMIC {MAX_PER_DAY} exceeds hard ceiling "
              f"{HARD_DAILY_CEILING}. $0 moved.")
        return 1
    spent = today_spent(state)
    if spent + PRICE_ATOMIC > MAX_PER_DAY:
        print(f"STOP: daily cap reached ({spent}/{MAX_PER_DAY} atomic). $0 moved.")
        return 1
    print(f"  daily spend so far: {spent} atomic; cap {MAX_PER_DAY}; "
          f"this payment {PRICE_ATOMIC}")

    dummy_probe(batch, offer, acc)

    try:
        from eth_account import Account
        from eth_account.messages import encode_typed_data
    except ImportError:
        print("STOP: eth-account not installed. Run: pip install eth-account. $0 moved.")
        return 1

    key = os.environ.get("AGENT_PRIVATE_KEY") or getpass.getpass(
        "Customer wallet private key (hidden, local only): ")
    acct = Account.from_key(key.strip())
    print(f"  buyer wallet: {acct.address}")
    if acct.address.lower() == EXPECTED["payTo"].lower():
        print("STOP: buyer == seller payTo. Use a different funded wallet. $0 moved.")
        return 1
    try:
        bal = usdc_balance(acct.address)
    except Exception as e:
        print(f"STOP: could not read buyer USDC balance ({type(e).__name__}). "
              "Failing closed. $0 moved.")
        return 1
    print(f"  buyer USDC balance: {bal / 1e6:.6f}")
    if bal < PRICE_ATOMIC:
        print("STOP: buyer needs >= 0.50 USDC on Base. $0 moved.")
        return 1

    phrase = f"PAY 0.50 USDC TO {EXPECTED['payTo']}"
    if input(f"Type exactly: {phrase}\n> ").strip() != phrase:
        print("Aborted. $0 moved.")
        return 1

    now = int(time.time())
    auth = {"from": acct.address, "to": acc["payTo"], "value": PRICE_ATOMIC,
            "validAfter": now - 5, "validBefore": now + 55,
            "nonce": "0x" + secrets.token_hex(32)}
    typed = {"types": {
                 "EIP712Domain": [
                     {"name": "name", "type": "string"},
                     {"name": "version", "type": "string"},
                     {"name": "chainId", "type": "uint256"},
                     {"name": "verifyingContract", "type": "address"}],
                 "TransferWithAuthorization": [
                     {"name": "from", "type": "address"},
                     {"name": "to", "type": "address"},
                     {"name": "value", "type": "uint256"},
                     {"name": "validAfter", "type": "uint256"},
                     {"name": "validBefore", "type": "uint256"},
                     {"name": "nonce", "type": "bytes32"}]},
             "primaryType": "TransferWithAuthorization",
             "domain": {"name": acc["extra"]["name"],
                        "version": acc["extra"]["version"],
                        "chainId": 8453,
                        "verifyingContract": EXPECTED["asset"]},
             "message": auth}
    sig = acct.sign_message(encode_typed_data(full_message=typed)).signature.hex()
    payload = {"x402Version": 2, "resource": offer["resource"], "accepted": acc,
               "extensions": offer.get("extensions", {}),
               "payload": {"signature": "0x" + sig.removeprefix("0x"),
                           "authorization": {
                               "from": auth["from"], "to": auth["to"],
                               "value": str(auth["value"]),
                               "validAfter": str(auth["validAfter"]),
                               "validBefore": str(auth["validBefore"]),
                               "nonce": auth["nonce"]}}}
    hdr = base64.b64encode(json.dumps(payload).encode()).decode()

    try:
        code, hdrs, text = http("POST", ENDPOINT, batch, {"PAYMENT-SIGNATURE": hdr})
    except Exception as e:
        freeze(state, f"network error after signing ({type(e).__name__}): "
                      "settlement unknown", batch["batch_id"])
        return 1

    print(f"  paid call: HTTP {code} {text[:400]}")
    if code == 200:
        receipt = {}
        if hdrs.get("payment-response"):
            try:
                receipt = json.loads(base64.b64decode(hdrs["payment-response"]))
            except Exception:
                pass
        tx = receipt.get("transaction") or receipt.get("txHash")
        state["spent_atomic"] = spent + PRICE_ATOMIC
        state["payments"].append({
            "tx": tx, "amount_atomic": PRICE_ATOMIC,
            "batch_id": batch["batch_id"],
            "at": datetime.now(timezone.utc).isoformat()})
        save_state(state)
        print(f"PAID 0.50 USDC -> {EXPECTED['payTo']}")
        if tx:
            print(f"  tx: https://basescan.org/tx/{tx}")
            rcode, _, rtext = http("GET", f"{BASE}/v1/receipts/{tx}")
            print(f"  server receipt lookup: HTTP {rcode} {rtext[:300]}")
        else:
            print("  WARNING: 200 without a tx hash in PAYMENT-RESPONSE. "
                  "Verify on Basescan before trusting settlement.")
        return 0
    if code == 402 and "payment_verification_failed" in text:
        print("Not settled: signature/authorization rejected at verification. "
              "No freeze; fix the cause before any new attempt. $0 moved.")
        return 1
    if code == 400:
        print("Not settled: malformed request rejected before verification. $0 moved.")
        return 1
    freeze(state, f"ambiguous paid-call outcome HTTP {code}: {text[:200]}",
           batch["batch_id"])
    return 1


# ---------------------------------------------------------------- self-test
def self_test() -> int:
    failures = []

    def check(name, cond):
        print(f"  [{'PASS' if cond else 'FAIL'}] {name}")
        if not cond:
            failures.append(name)

    good = {"x402Version": 2,
            "resource": {"url": ENDPOINT},
            "accepts": [dict(EXPECTED, maxTimeoutSeconds=60,
                             extra={"name": "USD Coin", "version": "2"})],
            "extensions": {"bazaar": {}}}
    check("valid challenge passes all checks",
          all(ok for _, ok, _ in validate_challenge(good)))

    for field, bad in [("amount", "500001"), ("payTo", "0x" + "1" * 40),
                       ("asset", "0x" + "2" * 40), ("network", "eip155:1"),
                       ("scheme", "upto")]:
        mutated = json.loads(json.dumps(good))
        mutated["accepts"][0][field] = bad
        check(f"wrong {field} is rejected",
              not all(ok for _, ok, _ in validate_challenge(mutated)))

    state = {"date": None, "spent_atomic": 0, "freeze": None, "payments": []}
    check("fresh state spends 0 today", today_spent(state) == 0)
    state["spent_atomic"] = MAX_PER_DAY
    check("daily cap blocks one more payment",
          today_spent(state) + PRICE_ATOMIC > MAX_PER_DAY)
    check("hard daily ceiling is $100", HARD_DAILY_CEILING == 100_000_000)
    check("price is exactly $0.50 atomic", PRICE_ATOMIC == 500000)

    try:
        from eth_account import Account
        from eth_account.messages import encode_typed_data
        acct = Account.create()  # ephemeral, unfunded, never broadcast
        now = int(time.time())
        auth = {"from": acct.address, "to": EXPECTED["payTo"], "value": PRICE_ATOMIC,
                "validAfter": now - 5, "validBefore": now + 55,
                "nonce": "0x" + secrets.token_hex(32)}
        typed = {"types": {
                     "EIP712Domain": [
                         {"name": "name", "type": "string"},
                         {"name": "version", "type": "string"},
                         {"name": "chainId", "type": "uint256"},
                         {"name": "verifyingContract", "type": "address"}],
                     "TransferWithAuthorization": [
                         {"name": "from", "type": "address"},
                         {"name": "to", "type": "address"},
                         {"name": "value", "type": "uint256"},
                         {"name": "validAfter", "type": "uint256"},
                         {"name": "validBefore", "type": "uint256"},
                         {"name": "nonce", "type": "bytes32"}]},
                 "primaryType": "TransferWithAuthorization",
                 "domain": {"name": "USD Coin", "version": "2", "chainId": 8453,
                            "verifyingContract": EXPECTED["asset"]},
                 "message": auth}
        signable = encode_typed_data(full_message=typed)
        signed = acct.sign_message(signable)
        recovered = Account.recover_message(signable, signature=signed.signature)
        check("offline EIP-712 signature recovers to signer",
              recovered.lower() == acct.address.lower())
    except ImportError:
        print("  [SKIP] eth-account not installed; signing test skipped")

    print(f"SELF-TEST {'PASS' if not failures else 'FAIL: ' + ', '.join(failures)}"
          " - $0 moved, nothing broadcast.")
    return 0 if not failures else 1


# ---------------------------------------------------------------- main
def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--execute", action="store_true",
                    help="Step 2: after Step 1 passes, request exact approval and pay once")
    ap.add_argument("--batch", help="JSON file with batch_id/currency/entries")
    ap.add_argument("--status", action="store_true", help="show spend/freeze state")
    ap.add_argument("--clear-freeze", action="store_true",
                    help="clear freeze after manual reconciliation")
    ap.add_argument("--self-test", action="store_true", help="offline policy tests")
    args = ap.parse_args()

    if args.self_test:
        return self_test()

    state = load_state()
    if args.status:
        print(json.dumps({**state, "spent_today_atomic": today_spent(state),
                          "max_per_day_atomic": MAX_PER_DAY,
                          "state_file": str(STATE_FILE)}, indent=2))
        return 0
    if args.clear_freeze:
        if not state.get("freeze"):
            print("Not frozen. Nothing to clear.")
            return 0
        print(f"Current freeze: {json.dumps(state['freeze'], indent=2)}")
        print("Clear ONLY if you have reconciled on-chain (Basescan/receipt) "
              "whether that payment settled.")
        if input("Type exactly: CLEAR FREEZE AFTER RECONCILIATION\n> ").strip() \
                != "CLEAR FREEZE AFTER RECONCILIATION":
            print("Aborted. Freeze remains.")
            return 1
        state["freeze"] = None
        save_state(state)
        print("Freeze cleared.")
        return 0

    if state.get("freeze") and args.execute:
        print(f"STOP: agent is FROZEN ({state['freeze']}). Reconcile first. $0 moved.")
        return 1

    batch = SAMPLE_BATCH
    if args.batch:
        batch = json.loads(pathlib.Path(args.batch).read_text())
        if not batch.get("batch_id") or not batch.get("entries"):
            print("STOP: batch file needs batch_id and entries. $0 moved.")
            return 1

    offer, acc = step1_verify(batch)
    if not args.execute:
        print("Dry run complete. Re-run with --execute to request approval "
              "for exactly one $0.50 payment.")
        return 0
    return step2_execute(batch, offer, acc, state)


if __name__ == "__main__":
    sys.exit(main())
