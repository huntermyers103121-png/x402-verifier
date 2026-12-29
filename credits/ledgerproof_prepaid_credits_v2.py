#!/usr/bin/env python3
"""LedgerProof prepaid credits + Pattern B ticket booth — service credits, NOT money.

One credit = one LedgerProof verification call (list price $0.50).
Credits are issued ONLY against a unique, already-settled payment reference
(x402 tx hash / settlement receipt). They are:
  - not currency, not a stablecoin, not redeemable for cash
  - non-transferable between accounts (no transfer operation exists)
  - redeemable exactly once per call, idempotent per audit hash

Accounting (cents, double-entry, trial balance must net to zero):
  issue : Dr 1010:EXTERNAL_CLEARED   Cr 2100:PREPAID_CREDIT_LIABILITY
  redeem: Dr 2100:PREPAID_CREDIT_LIABILITY  Cr 4000:VERIFICATION_REVENUE
  refund: Dr 2100:PREPAID_CREDIT_LIABILITY  Cr 1010:EXTERNAL_CLEARED
          (only for unused credits, owner-initiated, reason required)

Safety:
  - API keys shown once, stored only as SHA-256 hashes
  - payment_ref is globally unique: replaying a settlement cannot double-issue
  - same payment_ref with different terms = conflict, nothing issued
  - redemption is a CAS decrement; concurrent redeems cannot overspend
  - same audit_hash replay returns the original redemption, no double charge
  - owner operations require a token >= 16 chars (env LP_CREDITS_OWNER_TOKEN)
  - stdlib only, SQLite WAL, refuses :memory: (ledger must be durable)

This module moves no money. Issuance records that settled money already
arrived elsewhere; it never creates USD/USDC value.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import pathlib

PRICE_CENTS_PER_CREDIT = 50
MAX_CREDITS_PER_ISSUE = 100_000
MAX_CREDITS_PER_REDEEM = 1  # one call, one credit — by design


class CreditError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _now() -> int:
    return int(time.time())


def _hash_key(api_key: str) -> str:
    return hashlib.sha256(api_key.encode()).hexdigest()


def _clean_ref(value, field: str, max_len: int = 200) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CreditError("invalid", f"{field} must be a non-empty string")
    value = value.strip()
    if len(value) > max_len or any(ord(c) < 32 for c in value):
        raise CreditError("invalid", f"{field} is malformed")
    return value


SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts(
  account_id TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  api_key_hash TEXT NOT NULL UNIQUE,
  balance_credits INTEGER NOT NULL DEFAULT 0 CHECK(balance_credits >= 0),
  created_at INTEGER NOT NULL,
  disabled INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS issues(
  issue_id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(account_id),
  payment_ref TEXT NOT NULL UNIQUE,
  credits INTEGER NOT NULL CHECK(credits > 0),
  amount_cents INTEGER NOT NULL CHECK(amount_cents > 0),
  rail TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS redemptions(
  redemption_id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(account_id),
  audit_hash TEXT NOT NULL UNIQUE,
  credits INTEGER NOT NULL CHECK(credits > 0),
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS refunds(
  refund_id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(account_id),
  payment_ref TEXT NOT NULL UNIQUE,
  credits INTEGER NOT NULL CHECK(credits > 0),
  reason TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS journals(
  journal_id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  ref TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE(kind, ref)
);
CREATE TABLE IF NOT EXISTS journal_lines(
  journal_id TEXT NOT NULL REFERENCES journals(journal_id),
  account TEXT NOT NULL,
  debit_cents INTEGER NOT NULL DEFAULT 0 CHECK(debit_cents >= 0),
  credit_cents INTEGER NOT NULL DEFAULT 0 CHECK(credit_cents >= 0)
);
CREATE TABLE IF NOT EXISTS audit(
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  event TEXT NOT NULL,
  detail TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_issues_account ON issues(account_id);
CREATE INDEX IF NOT EXISTS idx_redemptions_account ON redemptions(account_id);
"""


class PrepaidCredits:
    def __init__(self, db_path: str):
        if db_path == ":memory:":
            raise CreditError("invalid", "refusing :memory: — credit ledger must be durable")
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self.db_path = db_path
        self._lock = threading.Lock()
        conn = self._connect()
        try:
            conn.executescript(SCHEMA)
            conn.commit()
        finally:
            conn.close()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=30000")
        return conn

    # -- internals ---------------------------------------------------------
    def _audit(self, conn, event: str, detail: dict) -> None:
        row = conn.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        prev = row["hash"] if row else "GENESIS"
        body = json.dumps(detail, sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(f"{prev}|{event}|{body}".encode()).hexdigest()
        conn.execute(
            "INSERT INTO audit(event,detail,prev_hash,hash,created_at) VALUES(?,?,?,?,?)",
            (event, body, prev, digest, _now()),
        )

    def _journal(self, conn, kind: str, ref: str, lines: list[tuple[str, int, int]]) -> None:
        debits = sum(d for _, d, _ in lines)
        credits = sum(c for _, _, c in lines)
        if debits != credits or debits <= 0:
            raise CreditError("journal", "journal lines must balance and be positive")
        jid = f"j_{secrets.token_hex(12)}"
        conn.execute(
            "INSERT INTO journals(journal_id,kind,ref,created_at) VALUES(?,?,?,?)",
            (jid, kind, ref, _now()),
        )
        for account, debit, credit in lines:
            conn.execute(
                "INSERT INTO journal_lines(journal_id,account,debit_cents,credit_cents)"
                " VALUES(?,?,?,?)",
                (jid, account, debit, credit),
            )

    def _account_by_key(self, conn, api_key: str) -> sqlite3.Row:
        if not isinstance(api_key, str) or not api_key:
            raise CreditError("unauthorized", "missing api key")
        row = conn.execute(
            "SELECT * FROM accounts WHERE api_key_hash=?", (_hash_key(api_key),)
        ).fetchone()
        if row is None or row["disabled"]:
            raise CreditError("unauthorized", "unknown or disabled api key")
        return row

    # -- owner operations --------------------------------------------------
    def create_account(self, label: str) -> dict:
        label = _clean_ref(label, "label", 120)
        account_id = f"acct_{secrets.token_hex(8)}"
        api_key = "lpk_" + secrets.token_urlsafe(32)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "INSERT INTO accounts(account_id,label,api_key_hash,balance_credits,created_at)"
                    " VALUES(?,?,?,0,?)",
                    (account_id, label, _hash_key(api_key), _now()),
                )
                self._audit(conn, "account_created", {"account_id": account_id, "label": label})
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
        # api_key is returned exactly once; only its hash is stored.
        return {"account_id": account_id, "label": label, "api_key": api_key,
                "balance_credits": 0}

    def issue(self, account_id: str, credits: int, payment_ref: str,
              amount_cents: int, rail: str = "x402-usdc-base") -> dict:
        """Issue credits against an already-settled payment. Idempotent by
        payment_ref: exact replay returns the original issue; different
        terms under the same ref conflict and issue nothing."""
        payment_ref = _clean_ref(payment_ref, "payment_ref")
        rail = _clean_ref(rail, "rail", 60)
        if isinstance(credits, bool) or not isinstance(credits, int) \
                or not (1 <= credits <= MAX_CREDITS_PER_ISSUE):
            raise CreditError("invalid", "credits out of range")
        if isinstance(amount_cents, bool) or not isinstance(amount_cents, int) \
                or amount_cents != credits * PRICE_CENTS_PER_CREDIT:
            raise CreditError(
                "terms_mismatch",
                f"amount_cents must equal credits x {PRICE_CENTS_PER_CREDIT} "
                f"(={credits * PRICE_CENTS_PER_CREDIT}); got {amount_cents!r}")
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                existing = conn.execute(
                    "SELECT * FROM issues WHERE payment_ref=?", (payment_ref,)
                ).fetchone()
                if existing is not None:
                    if (existing["account_id"] == account_id
                            and existing["credits"] == credits
                            and existing["amount_cents"] == amount_cents
                            and existing["rail"] == rail):
                        conn.execute("COMMIT")
                        return {"status": "ALREADY_ISSUED",
                                "issue_id": existing["issue_id"],
                                "account_id": account_id, "credits": credits,
                                "payment_ref": payment_ref}
                    conn.execute("ROLLBACK")
                    raise CreditError(
                        "conflict",
                        "payment_ref already issued with different terms; frozen")
                acct = conn.execute(
                    "SELECT * FROM accounts WHERE account_id=?", (account_id,)
                ).fetchone()
                if acct is None or acct["disabled"]:
                    conn.execute("ROLLBACK")
                    raise CreditError("not_found", "unknown or disabled account")
                issue_id = f"iss_{secrets.token_hex(12)}"
                conn.execute(
                    "INSERT INTO issues(issue_id,account_id,payment_ref,credits,"
                    "amount_cents,rail,created_at) VALUES(?,?,?,?,?,?,?)",
                    (issue_id, account_id, payment_ref, credits, amount_cents, rail, _now()),
                )
                conn.execute(
                    "UPDATE accounts SET balance_credits=balance_credits+? WHERE account_id=?",
                    (credits, account_id),
                )
                self._journal(conn, "issue", payment_ref, [
                    ("1010:EXTERNAL_CLEARED", amount_cents, 0),
                    ("2100:PREPAID_CREDIT_LIABILITY", 0, amount_cents),
                ])
                self._audit(conn, "credits_issued", {
                    "account_id": account_id, "credits": credits,
                    "amount_cents": amount_cents, "payment_ref": payment_ref, "rail": rail})
                balance = conn.execute(
                    "SELECT balance_credits FROM accounts WHERE account_id=?",
                    (account_id,)).fetchone()["balance_credits"]
                conn.execute("COMMIT")
                return {"status": "ISSUED", "issue_id": issue_id,
                        "account_id": account_id, "credits": credits,
                        "balance_credits": balance, "payment_ref": payment_ref}
            except CreditError:
                raise
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()

    def refund_unused(self, account_id: str, credits: int, payment_ref: str,
                      reason: str) -> dict:
        """Reverse unused credits (owner-initiated, e.g. settled payment was
        refunded on the rail). Never drives balance negative; the actual
        money refund happens on the payment rail, not here."""
        payment_ref = _clean_ref(payment_ref, "payment_ref")
        reason = _clean_ref(reason, "reason", 300)
        if isinstance(credits, bool) or not isinstance(credits, int) or credits < 1:
            raise CreditError("invalid", "credits must be a positive integer")
        amount_cents = credits * PRICE_CENTS_PER_CREDIT
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                existing = conn.execute(
                    "SELECT * FROM refunds WHERE payment_ref=?", (payment_ref,)
                ).fetchone()
                if existing is not None:
                    conn.execute("COMMIT")
                    return {"status": "ALREADY_REFUNDED",
                            "refund_id": existing["refund_id"]}
                cur = conn.execute(
                    "UPDATE accounts SET balance_credits=balance_credits-? "
                    "WHERE account_id=? AND balance_credits>=? AND disabled=0",
                    (credits, account_id, credits),
                )
                if cur.rowcount != 1:
                    conn.execute("ROLLBACK")
                    raise CreditError("insufficient",
                                      "cannot refund more credits than the unused balance")
                refund_id = f"ref_{secrets.token_hex(12)}"
                conn.execute(
                    "INSERT INTO refunds(refund_id,account_id,payment_ref,credits,reason,"
                    "created_at) VALUES(?,?,?,?,?,?)",
                    (refund_id, account_id, payment_ref, credits, reason, _now()),
                )
                self._journal(conn, "refund", payment_ref, [
                    ("2100:PREPAID_CREDIT_LIABILITY", amount_cents, 0),
                    ("1010:EXTERNAL_CLEARED", 0, amount_cents),
                ])
                self._audit(conn, "credits_refunded", {
                    "account_id": account_id, "credits": credits,
                    "payment_ref": payment_ref, "reason": reason})
                conn.execute("COMMIT")
                return {"status": "REFUNDED", "refund_id": refund_id,
                        "account_id": account_id, "credits": credits}
            except CreditError:
                raise
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()

    # -- customer operations -------------------------------------------------
    def balance(self, api_key: str) -> dict:
        conn = self._connect()
        try:
            acct = self._account_by_key(conn, api_key)
            return {"account_id": acct["account_id"],
                    "balance_credits": acct["balance_credits"],
                    "price_cents_per_credit": PRICE_CENTS_PER_CREDIT,
                    "redeemable_for": "LedgerProof verification calls only",
                    "cash_redemption": False, "transferable": False}
        finally:
            conn.close()

    def redeem(self, api_key: str, audit_hash: str) -> dict:
        """Spend exactly one credit for one verification call. Idempotent by
        audit_hash: replay by the same account returns the original
        redemption; the same audit_hash under another account conflicts."""
        audit_hash = _clean_ref(audit_hash, "audit_hash", 128)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                acct = self._account_by_key(conn, api_key)
                existing = conn.execute(
                    "SELECT * FROM redemptions WHERE audit_hash=?", (audit_hash,)
                ).fetchone()
                if existing is not None:
                    if existing["account_id"] != acct["account_id"]:
                        conn.execute("ROLLBACK")
                        raise CreditError(
                            "conflict", "audit_hash already redeemed by another account")
                    conn.execute("COMMIT")
                    return {"status": "ALREADY_REDEEMED",
                            "redemption_id": existing["redemption_id"],
                            "account_id": acct["account_id"],
                            "balance_credits": acct["balance_credits"]}
                cur = conn.execute(
                    "UPDATE accounts SET balance_credits=balance_credits-1 "
                    "WHERE account_id=? AND balance_credits>=1",
                    (acct["account_id"],),
                )
                if cur.rowcount != 1:
                    conn.execute("ROLLBACK")
                    raise CreditError("insufficient", "no credits remaining")
                redemption_id = f"red_{secrets.token_hex(12)}"
                conn.execute(
                    "INSERT INTO redemptions(redemption_id,account_id,audit_hash,credits,"
                    "created_at) VALUES(?,?,?,?,?)",
                    (redemption_id, acct["account_id"], audit_hash, 1, _now()),
                )
                self._journal(conn, "redeem", audit_hash, [
                    ("2100:PREPAID_CREDIT_LIABILITY", PRICE_CENTS_PER_CREDIT, 0),
                    ("4000:VERIFICATION_REVENUE", 0, PRICE_CENTS_PER_CREDIT),
                ])
                self._audit(conn, "credit_redeemed", {
                    "account_id": acct["account_id"], "audit_hash": audit_hash})
                balance = conn.execute(
                    "SELECT balance_credits FROM accounts WHERE account_id=?",
                    (acct["account_id"],)).fetchone()["balance_credits"]
                conn.execute("COMMIT")
                return {"status": "REDEEMED", "redemption_id": redemption_id,
                        "account_id": acct["account_id"], "balance_credits": balance}
            except CreditError:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()

    # -- verification ---------------------------------------------------------
    def trial_balance(self) -> dict:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT account, SUM(debit_cents) d, SUM(credit_cents) c "
                "FROM journal_lines GROUP BY account ORDER BY account").fetchall()
            accounts = {r["account"]: {"debit_cents": r["d"], "credit_cents": r["c"],
                                       "net_cents": r["d"] - r["c"]} for r in rows}
            total_net = sum(a["net_cents"] for a in accounts.values())
            outstanding = conn.execute(
                "SELECT COALESCE(SUM(balance_credits),0) s FROM accounts").fetchone()["s"]
            liability = accounts.get("2100:PREPAID_CREDIT_LIABILITY", {}).get("net_cents", 0)
            return {"accounts": accounts, "total_net_cents": total_net,
                    "balanced": total_net == 0,
                    "outstanding_credits": outstanding,
                    "liability_matches_outstanding":
                        liability == -outstanding * PRICE_CENTS_PER_CREDIT}
        finally:
            conn.close()

    def verify_audit_chain(self) -> bool:
        conn = self._connect()
        try:
            prev = "GENESIS"
            for row in conn.execute("SELECT * FROM audit ORDER BY seq"):
                expect = hashlib.sha256(
                    f"{prev}|{row['event']}|{row['detail']}".encode()).hexdigest()
                if row["prev_hash"] != prev or row["hash"] != expect:
                    return False
                prev = row["hash"]
            return True
        finally:
            conn.close()



# ==========================================================================
# Pattern B ticket booth: challenge -> exchange -> scoped single-use ticket.
#
# Identity and settlement stay separate:
#   identity  = registered Ed25519 key, bound to a prepaid account only
#               after BOTH proof-of-possession of the private key AND
#               presentation of the account API key (owner-issued, shown
#               once, stored hashed). Self-registering an arbitrary key
#               alone binds nothing.
#   payment   = prepaid credit balance, issued only against settled refs.
#   ticket    = short-lived HMAC-signed token, scope "verify-ledger:1",
#               bound to one audit_hash, single-use jti, debit happens
#               atomically at redemption (never at mint).
#
# Replay surfaces closed:
#   - challenge nonce: 256-bit, stored hashed, 120s TTL, atomic
#     conditional burn (UPDATE ... WHERE consumed_at IS NULL) inside
#     BEGIN IMMEDIATE on the shared SQLite store. Multi-instance
#     deployments MUST share this DB (persistent disk / one instance);
#     per-process nonce sets would replay across instances.
#   - signature commits to fingerprint + nonce + scope + audit_hash, so
#     a signature for a cheap scope/batch cannot mint another.
#   - fingerprint = full SHA-256 of the public key (high entropy);
#     challenge for an unknown fingerprint returns an identical-shape
#     decoy nonce that is never stored, and both challenge and exchange
#     are rate-limited per fingerprint and per IP.
#   - ticket replay: spent jti inserted in the same transaction as the
#     CAS credit debit; key rotation/revocation kills outstanding
#     tickets via the kv (key version) claim.
# ==========================================================================

TICKET_SCOPE = "verify-ledger:1"
CHALLENGE_TTL_SECONDS = 120
TICKET_TTL_SECONDS = 300
RATE_WINDOW_SECONDS = 60
RATE_LIMIT_FINGERPRINT = 10
RATE_LIMIT_IP = 30

TICKET_SCHEMA = """
CREATE TABLE IF NOT EXISTS agent_keys(
  account_id TEXT PRIMARY KEY REFERENCES accounts(account_id),
  fingerprint TEXT NOT NULL UNIQUE,
  pubkey BLOB NOT NULL,
  key_version INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS challenges(
  nonce_hash TEXT PRIMARY KEY,
  purpose TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  account_id TEXT,
  scope TEXT,
  audit_hash TEXT,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER
);
CREATE TABLE IF NOT EXISTS spent_tickets(
  jti TEXT PRIMARY KEY,
  account_id TEXT NOT NULL,
  audit_hash TEXT NOT NULL,
  redeemed_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS rate_events(
  bucket TEXT NOT NULL,
  ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rate_bucket_ts ON rate_events(bucket, ts);
CREATE TABLE IF NOT EXISTS pending_keys(
  fingerprint TEXT PRIMARY KEY,
  pubkey BLOB NOT NULL,
  created_at INTEGER NOT NULL
);
"""

# -- Ed25519 verify (RFC 8032), stdlib only --------------------------------
_ED_Q = 2 ** 255 - 19
_ED_L = 2 ** 252 + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_I = pow(2, (_ED_Q - 1) // 4, _ED_Q)


def _ed_decode_point(data: bytes):
    if len(data) != 32:
        raise ValueError("bad point length")
    bits = int.from_bytes(data, "little")
    y = bits & ((1 << 255) - 1)
    sign = bits >> 255
    if y >= _ED_Q:
        raise ValueError("non-canonical y")
    # x^2 = (y^2 - 1) / (d*y^2 + 1)
    u = (y * y - 1) % _ED_Q
    v = (_ED_D * y * y + 1) % _ED_Q
    x = pow(u * pow(v, _ED_Q - 2, _ED_Q) % _ED_Q, (_ED_Q + 3) // 8, _ED_Q)
    if (v * x * x - u) % _ED_Q != 0:
        x = x * _ED_I % _ED_Q
    if (v * x * x - u) % _ED_Q != 0:
        raise ValueError("point not on curve")
    if x == 0 and sign:
        raise ValueError("invalid sign bit for x=0")
    if (x & 1) != sign:
        x = _ED_Q - x
    return (x, y)


def _ed_add(p, q):
    x1, y1 = p
    x2, y2 = q
    t = _ED_D * x1 * x2 * y1 * y2 % _ED_Q
    x3 = (x1 * y2 + x2 * y1) * pow(1 + t, _ED_Q - 2, _ED_Q) % _ED_Q
    y3 = (y1 * y2 + x1 * x2) * pow(1 - t, _ED_Q - 2, _ED_Q) % _ED_Q
    return (x3, y3)


def _ed_mul(p, e: int):
    result = (0, 1)  # identity
    addend = p
    while e > 0:
        if e & 1:
            result = _ed_add(result, addend)
        addend = _ed_add(addend, addend)
        e >>= 1
    return result


_ED_B = _ed_decode_point(bytes.fromhex(
    "5866666666666666666666666666666666666666666666666666666666666666"))


def ed25519_verify(pubkey: bytes, message: bytes, signature: bytes) -> bool:
    """Strict-ish RFC 8032 verification: canonical points, S < L,
    small-order public key / R rejected, cofactorless equation."""
    try:
        if len(pubkey) != 32 or len(signature) != 64:
            return False
        a = _ed_decode_point(pubkey)
        r = _ed_decode_point(signature[:32])
        s = int.from_bytes(signature[32:], "little")
        if s >= _ED_L:
            return False
        if _ed_mul(a, 8) == (0, 1) or _ed_mul(r, 8) == (0, 1):
            return False  # small-order component
        k = int.from_bytes(
            hashlib.sha512(signature[:32] + pubkey + message).digest(),
            "little") % _ED_L
        return _ed_mul(_ED_B, s) == _ed_add(r, _ed_mul(a, k))
    except (ValueError, ZeroDivisionError):
        return False


def _b64u(data: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64u_decode(text: str) -> bytes:
    import base64
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _fingerprint(pubkey: bytes) -> str:
    return hashlib.sha256(pubkey).hexdigest()


def _register_message(account_id: str, pubkey_hex: str, nonce: str) -> bytes:
    return (f"ledgerproof-ticket-register-v1\n{account_id}\n"
            f"{pubkey_hex}\n{nonce}").encode()


def _exchange_message(fingerprint: str, nonce: str, scope: str,
                      audit_hash: str) -> bytes:
    return (f"ledgerproof-ticket-exchange-v1\n{fingerprint}\n{nonce}\n"
            f"{scope}\n{audit_hash}").encode()


class TicketBooth:
    """Pattern B mint + redemption, sharing the prepaid-credits DB."""

    def __init__(self, credits: PrepaidCredits, signing_secret: str):
        if not isinstance(signing_secret, str) or len(signing_secret) < 32:
            raise CreditError(
                "config",
                "LP_TICKET_SIGNING_SECRET must be >=32 chars in env; "
                "ticket booth fails closed without it")
        self.credits = credits
        self._secret = signing_secret.encode()
        conn = credits._connect()
        try:
            conn.executescript(TICKET_SCHEMA)
            conn.commit()
        finally:
            conn.close()

    # -- internals ---------------------------------------------------------
    def _rate_limit(self, conn, fingerprint: str, client_ip: str) -> None:
        now = _now()
        conn.execute("DELETE FROM rate_events WHERE ts<?",
                     (now - RATE_WINDOW_SECONDS,))
        for bucket, limit in ((f"fp:{fingerprint}", RATE_LIMIT_FINGERPRINT),
                              (f"ip:{client_ip}", RATE_LIMIT_IP)):
            count = conn.execute(
                "SELECT COUNT(*) c FROM rate_events WHERE bucket=? AND ts>=?",
                (bucket, now - RATE_WINDOW_SECONDS)).fetchone()["c"]
            if count >= limit:
                raise CreditError("rate_limited", "too many requests")
            conn.execute("INSERT INTO rate_events(bucket,ts) VALUES(?,?)",
                         (bucket, now))

    def _issue_challenge(self, purpose, fingerprint, account_id, scope,
                         audit_hash, client_ip, store=True, pending_pubkey=None) -> dict:
        nonce = secrets.token_urlsafe(32)
        expires = _now() + CHALLENGE_TTL_SECONDS
        with self.credits._lock:
            conn = self.credits._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                self._rate_limit(conn, fingerprint, client_ip)
                if pending_pubkey is not None:
                    conn.execute(
                        "INSERT INTO pending_keys(fingerprint,pubkey,created_at) "
                        "VALUES(?,?,?) ON CONFLICT(fingerprint) DO UPDATE SET "
                        "pubkey=excluded.pubkey, created_at=excluded.created_at",
                        (fingerprint, pending_pubkey, _now()))
                if store:
                    conn.execute(
                        "INSERT INTO challenges(nonce_hash,purpose,fingerprint,"
                        "account_id,scope,audit_hash,expires_at) "
                        "VALUES(?,?,?,?,?,?,?)",
                        (hashlib.sha256(nonce.encode()).hexdigest(), purpose,
                         fingerprint, account_id, scope, audit_hash, expires))
                conn.execute("COMMIT")
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()
        return {"nonce": nonce, "expires_at": expires,
                "ttl_seconds": CHALLENGE_TTL_SECONDS}

    def _burn_challenge(self, conn, nonce, purpose, fingerprint,
                        scope=None, audit_hash=None, account_id=None) -> None:
        """Atomic conditional burn. Caller holds BEGIN IMMEDIATE."""
        row = conn.execute(
            "SELECT * FROM challenges WHERE nonce_hash=?",
            (hashlib.sha256(str(nonce).encode()).hexdigest(),)).fetchone()
        ok = (
            row is not None and row["purpose"] == purpose
            and row["fingerprint"] == fingerprint
            and (scope is None or row["scope"] == scope)
            and (audit_hash is None or row["audit_hash"] == audit_hash)
            and (account_id is None or row["account_id"] == account_id)
            and row["expires_at"] > _now() and row["consumed_at"] is None)
        if not ok:
            raise CreditError("unauthorized", "invalid or expired challenge")
        cur = conn.execute(
            "UPDATE challenges SET consumed_at=? WHERE nonce_hash=? "
            "AND consumed_at IS NULL AND expires_at>?",
            (_now(), row["nonce_hash"], _now()))
        if cur.rowcount != 1:
            raise CreditError("unauthorized", "challenge already used")

    # -- registration ceremony ---------------------------------------------
    def register_challenge(self, account_id: str, pubkey_hex: str,
                           client_ip: str = "-") -> dict:
        account_id = _clean_ref(account_id, "account_id", 64)
        try:
            pubkey = bytes.fromhex(str(pubkey_hex))
            _ed_decode_point(pubkey)
        except (ValueError, TypeError):
            raise CreditError("invalid", "pubkey must be a 32-byte Ed25519 key (hex)")
        return self._issue_challenge(
            "register", _fingerprint(pubkey), account_id, None, None,
            client_ip, pending_pubkey=pubkey)

    def register(self, api_key: str, nonce: str, signature_hex: str) -> dict:
        """Bind key to account: requires account API key AND private-key
        proof-of-possession over the registration challenge."""
        try:
            signature = bytes.fromhex(str(signature_hex))
        except (ValueError, TypeError):
            raise CreditError("unauthorized", "invalid signature")
        with self.credits._lock:
            conn = self.credits._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                acct = self.credits._account_by_key(conn, api_key)
                row = conn.execute(
                    "SELECT * FROM challenges WHERE nonce_hash=?",
                    (hashlib.sha256(str(nonce).encode()).hexdigest(),)
                ).fetchone()
                if row is None or row["account_id"] != acct["account_id"]:
                    raise CreditError("unauthorized", "invalid or expired challenge")
                # Pubkey is recovered from the fingerprint-bound challenge
                # only via the caller re-presenting it in the message; the
                # stored fingerprint pins which key may register.
                fingerprint = row["fingerprint"]
                pubkey = self._pending_pubkey(conn, fingerprint)
                if pubkey is None or not ed25519_verify(
                        pubkey,
                        _register_message(acct["account_id"],
                                          pubkey.hex(), str(nonce)),
                        signature):
                    raise CreditError("unauthorized", "proof-of-possession failed")
                self._burn_challenge(conn, nonce, "register", fingerprint,
                                     account_id=acct["account_id"])
                existing = conn.execute(
                    "SELECT * FROM agent_keys WHERE account_id=?",
                    (acct["account_id"],)).fetchone()
                version = (existing["key_version"] + 1) if existing else 1
                clash = conn.execute(
                    "SELECT account_id FROM agent_keys WHERE fingerprint=?",
                    (fingerprint,)).fetchone()
                if clash is not None and clash["account_id"] != acct["account_id"]:
                    raise CreditError("conflict",
                                      "key already bound to another account")
                conn.execute(
                    "INSERT INTO agent_keys(account_id,fingerprint,pubkey,"
                    "key_version,created_at,revoked) VALUES(?,?,?,?,?,0) "
                    "ON CONFLICT(account_id) DO UPDATE SET "
                    "fingerprint=excluded.fingerprint, pubkey=excluded.pubkey, "
                    "key_version=excluded.key_version, revoked=0",
                    (acct["account_id"], fingerprint, pubkey, version, _now()))
                self.credits._audit(conn, "agent_key_registered", {
                    "account_id": acct["account_id"],
                    "fingerprint": fingerprint, "key_version": version})
                conn.execute("COMMIT")
                return {"status": "REGISTERED",
                        "account_id": acct["account_id"],
                        "fingerprint": fingerprint, "key_version": version}
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()

    # Registration challenges store only the fingerprint; the pubkey is
    # kept in a pending table written at challenge time so register()
    # never trusts a caller-supplied key that differs from the challenge.
    def _pending_pubkey(self, conn, fingerprint):
        row = conn.execute(
            "SELECT pubkey FROM pending_keys WHERE fingerprint=?",
            (fingerprint,)).fetchone()
        return bytes(row["pubkey"]) if row else None

    def revoke(self, api_key: str) -> dict:
        with self.credits._lock:
            conn = self.credits._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                acct = self.credits._account_by_key(conn, api_key)
                cur = conn.execute(
                    "UPDATE agent_keys SET revoked=1, "
                    "key_version=key_version+1 WHERE account_id=? AND revoked=0",
                    (acct["account_id"],))
                if cur.rowcount != 1:
                    raise CreditError("not_found", "no active agent key")
                self.credits._audit(conn, "agent_key_revoked",
                                    {"account_id": acct["account_id"]})
                conn.execute("COMMIT")
                return {"status": "REVOKED", "account_id": acct["account_id"]}
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()

    # -- challenge / exchange (the mint) ------------------------------------
    def challenge(self, fingerprint: str, scope: str, audit_hash: str,
                  client_ip: str = "-") -> dict:
        fingerprint = _clean_ref(fingerprint, "fingerprint", 64)
        scope = _clean_ref(scope, "scope", 64)
        audit_hash = _clean_ref(audit_hash, "audit_hash", 128)
        if scope != TICKET_SCOPE:
            raise CreditError("invalid", f"scope must be {TICKET_SCOPE}")
        conn = self.credits._connect()
        try:
            known = conn.execute(
                "SELECT 1 FROM agent_keys WHERE fingerprint=? AND revoked=0",
                (fingerprint,)).fetchone() is not None
        finally:
            conn.close()
        # Unknown fingerprint: identical-shape decoy, never stored, so the
        # endpoint is not an existence oracle.
        return self._issue_challenge("exchange", fingerprint, None, scope,
                                     audit_hash, client_ip, store=known)

    def exchange(self, fingerprint: str, nonce: str, signature_hex: str,
                 scope: str, audit_hash: str, client_ip: str = "-") -> dict:
        fingerprint = _clean_ref(fingerprint, "fingerprint", 64)
        scope = _clean_ref(scope, "scope", 64)
        audit_hash = _clean_ref(audit_hash, "audit_hash", 128)
        if scope != TICKET_SCOPE:
            raise CreditError("invalid", f"scope must be {TICKET_SCOPE}")
        try:
            signature = bytes.fromhex(str(signature_hex))
        except (ValueError, TypeError):
            raise CreditError("unauthorized", "invalid signature")
        with self.credits._lock:
            conn = self.credits._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                self._rate_limit(conn, fingerprint, client_ip)
                key = conn.execute(
                    "SELECT k.*, a.balance_credits, a.disabled FROM agent_keys k "
                    "JOIN accounts a ON a.account_id=k.account_id "
                    "WHERE k.fingerprint=? AND k.revoked=0",
                    (fingerprint,)).fetchone()
                if key is None or key["disabled"]:
                    raise CreditError("unauthorized", "invalid or expired challenge")
                if not ed25519_verify(
                        bytes(key["pubkey"]),
                        _exchange_message(fingerprint, str(nonce), scope,
                                          audit_hash),
                        signature):
                    raise CreditError("unauthorized", "signature verification failed")
                self._burn_challenge(conn, nonce, "exchange", fingerprint,
                                     scope=scope, audit_hash=audit_hash)
                if key["balance_credits"] < 1:
                    raise CreditError("insufficient", "no credits remaining")
                now = _now()
                claims = {
                    "iss": "ledgerproof-ticket-booth",
                    "sub": key["account_id"],
                    "scope": scope,
                    "audit_hash": audit_hash,
                    "credits": 1,
                    "kv": key["key_version"],
                    "jti": secrets.token_hex(16),
                    "iat": now,
                    "exp": now + TICKET_TTL_SECONDS,
                }
                header = {"alg": "HS256", "typ": "LPT"}
                signing_input = (
                    _b64u(json.dumps(header, separators=(",", ":")).encode())
                    + "." + _b64u(json.dumps(claims, separators=(",", ":"),
                                             sort_keys=True).encode()))
                sig = hmac.new(self._secret, signing_input.encode(),
                               hashlib.sha256).digest()
                ticket = signing_input + "." + _b64u(sig)
                self.credits._audit(conn, "ticket_minted", {
                    "account_id": key["account_id"], "jti": claims["jti"],
                    "scope": scope, "audit_hash": audit_hash})
                conn.execute("COMMIT")
                return {"ticket": ticket, "token_type": "Bearer",
                        "scope": scope, "audit_hash": audit_hash,
                        "expires_at": claims["exp"],
                        "ttl_seconds": TICKET_TTL_SECONDS}
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()

    # -- redemption (service-side only; owner-token gated over HTTP) --------
    def redeem_ticket(self, ticket: str, audit_hash: str) -> dict:
        audit_hash = _clean_ref(audit_hash, "audit_hash", 128)
        claims = self._verify_ticket(ticket)
        if claims.get("scope") != TICKET_SCOPE:
            raise CreditError("unauthorized", "ticket scope mismatch")
        if claims.get("audit_hash") != audit_hash:
            raise CreditError("unauthorized",
                              "ticket is bound to a different audit_hash")
        if claims.get("credits") != 1:
            raise CreditError("unauthorized", "ticket credit amount invalid")
        with self.credits._lock:
            conn = self.credits._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                key = conn.execute(
                    "SELECT * FROM agent_keys WHERE account_id=? AND revoked=0",
                    (claims["sub"],)).fetchone()
                if key is None or key["key_version"] != claims.get("kv"):
                    raise CreditError("unauthorized",
                                      "ticket key rotated or revoked")
                spent = conn.execute(
                    "SELECT * FROM spent_tickets WHERE jti=?",
                    (claims["jti"],)).fetchone()
                if spent is not None:
                    # Safe retry after a lost response: same ticket + same
                    # audit_hash returns the original redemption, no
                    # second debit. Any other reuse is a replay conflict.
                    if spent["account_id"] == claims["sub"] and \
                            spent["audit_hash"] == audit_hash:
                        prior = conn.execute(
                            "SELECT * FROM redemptions WHERE audit_hash=?",
                            (audit_hash,)).fetchone()
                        balance = conn.execute(
                            "SELECT balance_credits FROM accounts "
                            "WHERE account_id=?",
                            (claims["sub"],)).fetchone()["balance_credits"]
                        conn.execute("COMMIT")
                        return {"status": "ALREADY_REDEEMED",
                                "redemption_id": prior["redemption_id"],
                                "account_id": claims["sub"],
                                "balance_credits": balance}
                    raise CreditError("conflict", "ticket already redeemed")
                conn.execute(
                    "INSERT INTO spent_tickets(jti,account_id,audit_hash,"
                    "redeemed_at) VALUES(?,?,?,?)",
                    (claims["jti"], claims["sub"], audit_hash, _now()))
                existing = conn.execute(
                    "SELECT * FROM redemptions WHERE audit_hash=?",
                    (audit_hash,)).fetchone()
                if existing is not None:
                    raise CreditError("conflict",
                                      "audit_hash already redeemed")
                cur = conn.execute(
                    "UPDATE accounts SET balance_credits=balance_credits-1 "
                    "WHERE account_id=? AND balance_credits>=1 AND disabled=0",
                    (claims["sub"],))
                if cur.rowcount != 1:
                    raise CreditError("insufficient", "no credits remaining")
                redemption_id = f"red_{secrets.token_hex(12)}"
                conn.execute(
                    "INSERT INTO redemptions(redemption_id,account_id,"
                    "audit_hash,credits,created_at) VALUES(?,?,?,?,?)",
                    (redemption_id, claims["sub"], audit_hash, 1, _now()))
                self.credits._journal(conn, "redeem", audit_hash, [
                    ("2100:PREPAID_CREDIT_LIABILITY", PRICE_CENTS_PER_CREDIT, 0),
                    ("4000:VERIFICATION_REVENUE", 0, PRICE_CENTS_PER_CREDIT),
                ])
                self.credits._audit(conn, "ticket_redeemed", {
                    "account_id": claims["sub"], "jti": claims["jti"],
                    "audit_hash": audit_hash})
                balance = conn.execute(
                    "SELECT balance_credits FROM accounts WHERE account_id=?",
                    (claims["sub"],)).fetchone()["balance_credits"]
                conn.execute("COMMIT")
                return {"status": "REDEEMED", "redemption_id": redemption_id,
                        "account_id": claims["sub"],
                        "balance_credits": balance}
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()

    def _verify_ticket(self, ticket: str) -> dict:
        try:
            head_b64, claims_b64, sig_b64 = str(ticket).split(".")
            header = json.loads(_b64u_decode(head_b64))
            if header != {"alg": "HS256", "typ": "LPT"}:
                raise ValueError("header")
            expected = hmac.new(
                self._secret, f"{head_b64}.{claims_b64}".encode(),
                hashlib.sha256).digest()
            if not hmac.compare_digest(expected, _b64u_decode(sig_b64)):
                raise ValueError("signature")
            claims = json.loads(_b64u_decode(claims_b64))
            if claims.get("iss") != "ledgerproof-ticket-booth":
                raise ValueError("issuer")
            if not isinstance(claims.get("exp"), int) or claims["exp"] <= _now():
                raise ValueError("expired")
            if not isinstance(claims.get("jti"), str) or not claims["jti"]:
                raise ValueError("jti")
            return claims
        except (ValueError, TypeError, KeyError) as e:
            raise CreditError("unauthorized", f"invalid ticket ({e})")


# -- HTTP adapter ------------------------------------------------------------
def make_handler(svc: PrepaidCredits, owner_token: str,
                 booth: TicketBooth | None = None):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # keep secrets/keys out of logs
            pass

        def _send(self, code: int, payload: dict):
            body = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _body(self) -> dict:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > 65536:
                raise CreditError("invalid", "bad body length")
            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict):
                raise CreditError("invalid", "JSON object required")
            return data

        def _owner_ok(self) -> bool:
            token = self.headers.get("X-Owner-Token") or ""
            return len(owner_token) >= 16 and hmac.compare_digest(
                token.encode(), owner_token.encode())

        def _bearer(self) -> str:
            auth = self.headers.get("Authorization") or ""
            return auth[7:] if auth.startswith("Bearer ") else ""

        def _ip(self) -> str:
            # Direct peer only. Behind a trusted proxy, terminate rate
            # limiting there; never trust a caller-supplied XFF here.
            return self.client_address[0] if self.client_address else "-"

        def _send_backup(self):
            # Consistent SQLite snapshot via the backup API (WAL-safe).
            # Owner-token only: contains balances + hashed keys, no secrets.
            import tempfile
            fd, tmp = tempfile.mkstemp(suffix=".db")
            os.close(fd)
            try:
                src = svc._connect()
                dst = sqlite3.connect(tmp)
                try:
                    src.backup(dst)
                finally:
                    dst.close(); src.close()
                data = pathlib.Path(tmp).read_bytes()
            finally:
                os.unlink(tmp)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition",
                             "attachment; filename=ledgerproof-credits-backup.db")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _booth(self) -> TicketBooth:
            if booth is None:
                raise CreditError("config", "ticket booth not configured")
            return booth

        def do_GET(self):
            path = self.path.split("?")[0]
            try:
                if path == "/health":
                    return self._send(200, {
                        "ok": True, "service": "ledgerproof-credits",
                        "ticket_booth": booth is not None, "money_moved": 0})
                if path == "/v1/credits/balance":
                    return self._send(200, svc.balance(self._bearer()))
                if path == "/v1/credits/backup":
                    if not self._owner_ok():
                        return self._send(403, {"error": "owner token required"})
                    return self._send_backup()
                if path == "/v1/credits/trial-balance":
                    if not self._owner_ok():
                        return self._send(403, {"error": "owner token required"})
                    return self._send(200, svc.trial_balance())
                return self._send(404, {"error": "not found"})
            except CreditError as e:
                return self._send(403 if e.code == "unauthorized" else 400,
                                  {"error": e.code, "message": str(e)})

        def do_POST(self):
            path = self.path.split("?")[0]
            try:
                data = self._body()
                if path == "/v1/credits/accounts":
                    if not self._owner_ok():
                        return self._send(403, {"error": "owner token required"})
                    return self._send(201, svc.create_account(data.get("label", "")))
                if path == "/v1/credits/issue":
                    if not self._owner_ok():
                        return self._send(403, {"error": "owner token required"})
                    return self._send(200, svc.issue(
                        data.get("account_id", ""), data.get("credits"),
                        data.get("payment_ref", ""), data.get("amount_cents"),
                        data.get("rail", "x402-usdc-base")))
                if path == "/v1/credits/redeem":
                    return self._send(200, svc.redeem(
                        self._bearer(), data.get("audit_hash", "")))
                if path == "/v1/credits/refund-unused":
                    if not self._owner_ok():
                        return self._send(403, {"error": "owner token required"})
                    return self._send(200, svc.refund_unused(
                        data.get("account_id", ""), data.get("credits"),
                        data.get("payment_ref", ""), data.get("reason", "")))
                # Pattern B ticket booth
                if path == "/v1/tickets/register/challenge":
                    return self._send(200, self._booth().register_challenge(
                        data.get("account_id", ""), data.get("pubkey_hex", ""),
                        self._ip()))
                if path == "/v1/tickets/register":
                    return self._send(200, self._booth().register(
                        self._bearer(), data.get("nonce", ""),
                        data.get("signature_hex", "")))
                if path == "/v1/tickets/revoke":
                    return self._send(200, self._booth().revoke(self._bearer()))
                if path == "/v1/tickets/challenge":
                    return self._send(200, self._booth().challenge(
                        data.get("fingerprint", ""), data.get("scope", ""),
                        data.get("audit_hash", ""), self._ip()))
                if path == "/v1/tickets/exchange":
                    return self._send(200, self._booth().exchange(
                        data.get("fingerprint", ""), data.get("nonce", ""),
                        data.get("signature_hex", ""), data.get("scope", ""),
                        data.get("audit_hash", ""), self._ip()))
                if path == "/v1/tickets/redeem":
                    # Service-side only: the verifier redeems after it has
                    # the paid result ready; ticket holders cannot burn
                    # their own ticket without delivery. Accepts the owner
                    # token OR a scoped redeem token (LP_TICKET_REDEEM_TOKEN,
                    # shared with the proxy via env group; it authorizes
                    # ONLY this endpoint, never issue/backup/trial-balance).
                    redeem_token = os.environ.get("LP_TICKET_REDEEM_TOKEN", "")
                    presented = self.headers.get("X-Redeem-Token") or ""
                    redeem_ok = len(redeem_token) >= 16 and hmac.compare_digest(
                        presented.encode(), redeem_token.encode())
                    if not (self._owner_ok() or redeem_ok):
                        return self._send(403, {"error": "owner token required"})
                    return self._send(200, self._booth().redeem_ticket(
                        data.get("ticket", ""), data.get("audit_hash", "")))
                return self._send(404, {"error": "not found"})
            except CreditError as e:
                code = {"unauthorized": 403, "insufficient": 402,
                        "conflict": 409, "not_found": 404,
                        "rate_limited": 429, "config": 503}.get(e.code, 400)
                return self._send(code, {"error": e.code, "message": str(e)})
            except (ValueError, TypeError):
                return self._send(400, {"error": "invalid", "message": "malformed JSON"})

    return Handler


def _ed25519_keypair_and_sign(seed: bytes):
    """TEST-ONLY signer (RFC 8032). Production agents sign with their
    own key; this service only ever verifies."""
    h = hashlib.sha512(seed).digest()
    a_bytes = bytearray(h[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 63
    a_bytes[31] |= 64
    a = int.from_bytes(a_bytes, "little")
    pub_point = _ed_mul(_ED_B, a)

    def encode_point(p):
        x, y = p
        bits = y | ((x & 1) << 255)
        return bits.to_bytes(32, "little")

    pubkey = encode_point(pub_point)

    def sign(message: bytes) -> bytes:
        r = int.from_bytes(hashlib.sha512(h[32:] + message).digest(),
                           "little") % _ED_L
        r_enc = encode_point(_ed_mul(_ED_B, r))
        k = int.from_bytes(
            hashlib.sha512(r_enc + pubkey + message).digest(),
            "little") % _ED_L
        s = (r + k * a) % _ED_L
        return r_enc + s.to_bytes(32, "little")

    return pubkey, sign


def self_test() -> int:
    import tempfile
    checks = []

    def check(name, cond):
        checks.append((name, bool(cond)))
        if not cond:
            print(f"FAIL: {name}")

    def expect_error(name, code, fn):
        try:
            fn()
            check(name, False)
        except CreditError as e:
            check(name, e.code == code)

    # RFC 8032 TEST 1 vector pins the verifier to the standard.
    check("RFC8032 vector verifies", ed25519_verify(
        bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
        b"",
        bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                      "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")))
    check("RFC8032 tampered message rejected", not ed25519_verify(
        bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
        b"x",
        bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                      "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")))

    with tempfile.TemporaryDirectory() as tmp:
        svc = PrepaidCredits(os.path.join(tmp, "credits.db"))
        booth = TicketBooth(svc, "test-signing-secret-at-least-32-chars!!")
        expect_error("short signing secret fails closed", "config",
                     lambda: TicketBooth(svc, "short"))

        acct = svc.create_account("buyer-agent-1")
        svc.issue(acct["account_id"], 10, "0xtx1", 500)
        pubkey, sign = _ed25519_keypair_and_sign(b"\x01" * 32)
        fp = _fingerprint(pubkey)

        # Registration: PoP alone is not enough; API key alone is not enough.
        ch = booth.register_challenge(acct["account_id"], pubkey.hex(), "10.0.0.1")
        sig = sign(_register_message(acct["account_id"], pubkey.hex(),
                                     ch["nonce"])).hex()
        expect_error("register without account API key refused", "unauthorized",
                     lambda: booth.register("lpk_wrong", ch["nonce"], sig))
        expect_error("register with bad PoP refused", "unauthorized",
                     lambda: booth.register(acct["api_key"], ch["nonce"],
                                            "00" * 64))
        reg = booth.register(acct["api_key"], ch["nonce"], sig)
        check("register binds key after PoP + API key",
              reg["status"] == "REGISTERED" and reg["fingerprint"] == fp)
        expect_error("registration nonce replay refused", "unauthorized",
                     lambda: booth.register(acct["api_key"], ch["nonce"], sig))

        audit = "a" * 64
        # Unknown fingerprint: same shape, decoy never exchanges.
        decoy = booth.challenge("f" * 64, TICKET_SCOPE, audit, "10.0.0.2")
        real = booth.challenge(fp, TICKET_SCOPE, audit, "10.0.0.1")
        check("unknown fingerprint challenge is indistinguishable shape",
              set(decoy) == set(real) and decoy["ttl_seconds"] == real["ttl_seconds"])
        expect_error("decoy nonce cannot exchange", "unauthorized",
                     lambda: booth.exchange(
                         "f" * 64, decoy["nonce"],
                         sign(_exchange_message("f" * 64, decoy["nonce"],
                                                TICKET_SCOPE, audit)).hex(),
                         TICKET_SCOPE, audit, "10.0.0.2"))

        # Signature commits to scope + audit_hash.
        expect_error("signature for other audit_hash refused", "unauthorized",
                     lambda: booth.exchange(
                         fp, real["nonce"],
                         sign(_exchange_message(fp, real["nonce"],
                                                TICKET_SCOPE, "b" * 64)).hex(),
                         TICKET_SCOPE, audit, "10.0.0.1"))
        expect_error("non-allowlisted scope refused", "invalid",
                     lambda: booth.challenge(fp, "verify-ledger:100", audit,
                                             "10.0.0.1"))

        minted = booth.exchange(
            fp, real["nonce"],
            sign(_exchange_message(fp, real["nonce"], TICKET_SCOPE,
                                   audit)).hex(),
            TICKET_SCOPE, audit, "10.0.0.1")
        check("exchange mints scoped ticket, no debit at mint",
              minted["ticket"].count(".") == 2
              and svc.balance(acct["api_key"])["balance_credits"] == 10)
        expect_error("exchange nonce replay refused", "unauthorized",
                     lambda: booth.exchange(
                         fp, real["nonce"],
                         sign(_exchange_message(fp, real["nonce"],
                                                TICKET_SCOPE, audit)).hex(),
                         TICKET_SCOPE, audit, "10.0.0.1"))

        expect_error("ticket bound to its audit_hash", "unauthorized",
                     lambda: booth.redeem_ticket(minted["ticket"], "b" * 64))
        tampered = minted["ticket"][:-2] + (
            "aa" if not minted["ticket"].endswith("aa") else "bb")
        expect_error("tampered ticket refused", "unauthorized",
                     lambda: booth.redeem_ticket(tampered, audit))
        redeemed = booth.redeem_ticket(minted["ticket"], audit)
        check("redeem debits exactly 1 credit",
              redeemed["status"] == "REDEEMED"
              and redeemed["balance_credits"] == 9)
        replay = booth.redeem_ticket(minted["ticket"], audit)
        check("ticket retry returns original redemption, no second debit",
              replay["status"] == "ALREADY_REDEEMED"
              and replay["balance_credits"] == 9)

        # Expired challenge.
        ch2 = booth.challenge(fp, TICKET_SCOPE, "c" * 64, "10.0.0.1")
        conn = svc._connect()
        conn.execute("UPDATE challenges SET expires_at=? WHERE nonce_hash=?",
                     (_now() - 1,
                      hashlib.sha256(ch2["nonce"].encode()).hexdigest()))
        conn.commit(); conn.close()
        expect_error("expired challenge refused", "unauthorized",
                     lambda: booth.exchange(
                         fp, ch2["nonce"],
                         sign(_exchange_message(fp, ch2["nonce"],
                                                TICKET_SCOPE, "c" * 64)).hex(),
                         TICKET_SCOPE, "c" * 64, "10.0.0.1"))

        # Concurrent redeem of one ticket: exactly one wins.
        audit2 = "d" * 64
        ch3 = booth.challenge(fp, TICKET_SCOPE, audit2, "10.0.0.1")
        t2 = booth.exchange(
            fp, ch3["nonce"],
            sign(_exchange_message(fp, ch3["nonce"], TICKET_SCOPE,
                                   audit2)).hex(),
            TICKET_SCOPE, audit2, "10.0.0.1")["ticket"]
        results = []

        def worker():
            try:
                results.append(booth.redeem_ticket(t2, audit2)["status"])
            except CreditError as e:
                results.append(e.code)
        threads = [threading.Thread(target=worker) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        check("concurrent ticket redeem: exactly one wins",
              results.count("REDEEMED") == 1
              and results.count("ALREADY_REDEEMED") == 9
              and svc.balance(acct["api_key"])["balance_credits"] == 8)

        # Rotation kills outstanding tickets (kv claim).
        audit3 = "e" * 64
        ch4 = booth.challenge(fp, TICKET_SCOPE, audit3, "10.0.0.1")
        t3 = booth.exchange(
            fp, ch4["nonce"],
            sign(_exchange_message(fp, ch4["nonce"], TICKET_SCOPE,
                                   audit3)).hex(),
            TICKET_SCOPE, audit3, "10.0.0.1")["ticket"]
        pub2, sign2 = _ed25519_keypair_and_sign(b"\x02" * 32)
        chr_ = booth.register_challenge(acct["account_id"], pub2.hex(), "10.0.0.1")
        booth.register(acct["api_key"], chr_["nonce"],
                       sign2(_register_message(acct["account_id"],
                                               pub2.hex(),
                                               chr_["nonce"])).hex())
        expect_error("rotated key kills outstanding ticket", "unauthorized",
                     lambda: booth.redeem_ticket(t3, audit3))
        check("balance untouched by failed redeems",
              svc.balance(acct["api_key"])["balance_credits"] == 8)

        # Rate limit per fingerprint.
        limited = False
        for _ in range(RATE_LIMIT_FINGERPRINT + 2):
            try:
                booth.challenge(_fingerprint(pub2), TICKET_SCOPE, audit,
                                "10.0.0.9")
            except CreditError as e:
                limited = e.code == "rate_limited"
        check("challenge rate-limited per fingerprint", limited)

        # Backup snapshot restores to identical balances.
        import tempfile as _tf
        _fd, _tmp = _tf.mkstemp(suffix=".db"); os.close(_fd)
        _src = svc._connect(); _dst = sqlite3.connect(_tmp)
        _src.backup(_dst); _dst.close(); _src.close()
        _restored = PrepaidCredits(_tmp)
        check("backup snapshot restores balances",
              _restored.balance(acct["api_key"])["balance_credits"] == 8)
        os.unlink(_tmp)

        tb = svc.trial_balance()
        check("trial balance nets zero, liability matches",
              tb["balanced"] and tb["liability_matches_outstanding"]
              and tb["outstanding_credits"] == 8)
        check("audit chain verifies", svc.verify_audit_chain())

    passed = sum(1 for _, ok in checks if ok)
    print(f"SELF-TEST {passed}/{len(checks)} PASS — Pattern B ticket booth, "
          f"prepaid service credits only, not money, $0 moved, no network")
    return 0 if passed == len(checks) else 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="LedgerProof prepaid credits + Pattern B ticket booth")
    parser.add_argument("--db", default=os.environ.get(
        "LP_CREDITS_DB", "ledgerproof_credits.db"))
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("self-test")
    p = sub.add_parser("create-account"); p.add_argument("label")
    p = sub.add_parser("issue")
    p.add_argument("account_id"); p.add_argument("credits", type=int)
    p.add_argument("payment_ref"); p.add_argument("amount_cents", type=int)
    p.add_argument("--rail", default="x402-usdc-base")
    p = sub.add_parser("balance"); p.add_argument("api_key")
    p = sub.add_parser("redeem"); p.add_argument("api_key"); p.add_argument("audit_hash")
    p = sub.add_parser("refund-unused")
    p.add_argument("account_id"); p.add_argument("credits", type=int)
    p.add_argument("payment_ref"); p.add_argument("reason")
    sub.add_parser("trial-balance")
    p = sub.add_parser("serve")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8791")))
    args = parser.parse_args(argv)

    if args.cmd == "self-test":
        return self_test()
    svc = PrepaidCredits(args.db)
    try:
        if args.cmd == "create-account":
            out = svc.create_account(args.label)
        elif args.cmd == "issue":
            out = svc.issue(args.account_id, args.credits, args.payment_ref,
                            args.amount_cents, args.rail)
        elif args.cmd == "balance":
            out = svc.balance(args.api_key)
        elif args.cmd == "redeem":
            out = svc.redeem(args.api_key, args.audit_hash)
        elif args.cmd == "refund-unused":
            out = svc.refund_unused(args.account_id, args.credits,
                                    args.payment_ref, args.reason)
        elif args.cmd == "trial-balance":
            out = svc.trial_balance()
        elif args.cmd == "serve":
            token = os.environ.get("LP_CREDITS_OWNER_TOKEN", "")
            if len(token) < 16:
                print("STOP: LP_CREDITS_OWNER_TOKEN must be >=16 chars in env",
                      file=sys.stderr)
                return 2
            secret = os.environ.get("LP_TICKET_SIGNING_SECRET", "")
            booth = TicketBooth(svc, secret) if secret else None
            if booth is None:
                print("NOTE: LP_TICKET_SIGNING_SECRET unset — ticket booth "
                      "disabled (fail closed), credits API only",
                      file=sys.stderr)
            server = ThreadingHTTPServer((args.host, args.port),
                                         make_handler(svc, token, booth))
            print(f"ledgerproof-credits on {args.host}:{args.port} "
                  f"(ticket_booth={booth is not None}, $0 moved by this service)")
            server.serve_forever()
            return 0
    except CreditError as e:
        print(json.dumps({"error": e.code, "message": str(e)}))
        return 1
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
