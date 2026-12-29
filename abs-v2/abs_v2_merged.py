#!/usr/bin/env python3
"""
ABS V2 — corrected merged payout & ledger system (single file, stdlib only).

Merges the Go durable-backend design (durable jobs, hash-chained audit,
recovery state machine, fail-closed provider) with the Python provider
design (PayPal Payouts + Stripe, double-entry ledger, verified webhooks),
with the audit defects fixed:

  * Step 1 verification (no money) is split from Step 2 approval, which is
    split from dispatch. READY only means approval may be requested.
  * Approval binds exact amount + destination + rail + proposal, expires,
    and is single-use. Caps: $25/payout, $100/day hard ceilings.
  * Durable intent + reserve + cap debit commit BEFORE the provider call,
    with the provider idempotency key fixed in advance.
  * Timeout/5xx/ambiguity -> UNCERTAIN, reserve held, frozen for read-back
    reconcile. Never blind-retried, never auto-reversed, never refunded on
    a generic exception.
  * Ledger journals are unique per (proposal, kind); terminal posting is
    exactly-once and errors are never swallowed.
  * Webhook inbox (corrected core wired in 2026-12-27): the verified raw
    event is stored durably first; processed-marking commits with the
    apply step; failures stay pending for provider redelivery and for
    redrive_webhooks() after the retry window. sender_item_id is
    authoritative (never batch fallback), batch events resolve via
    batch_header, unknown events ack, HELD/UNCLAIMED/BLOCKED never release
    the reservation, RETURNED/REFUNDED after SETTLED reverses the
    settlement exactly once, and amount/receiver mismatches freeze.
    A webhook still never finalizes by itself: provider read-back decides.
    ABS batches are single-item by construction (create_payout sends one
    item), so batch fan-out completeness is one proposal per batch_ref.
  * Jobs use lease fencing tokens; a stale worker cannot mutate a job
    another worker reclaimed.
  * Live execution is OFF by default and needs two explicit env gates plus
    a fresh READY report and a separate exact approval. $0 moves otherwise.
  * Mock provider exists only for the in-process self-test and can never
    be selected by environment or CLI.
  * Corrected SQLite intent store is wired in (same DB, same transactions):
    every proposal gets an insert-only single-use payment intent bound to
    exact recipient + amount cap + rail; dispatch consumes it atomically
    with approval consumption and the reserve journal, debiting the
    cleared-funds subledger. Definite failure releases the hold back to
    cleared funds; verified settlement closes the intent with the provider
    reference; ambiguity/escalation keeps it RESERVED and frozen. Step 1
    READY now also requires cleared funds covering the payout. Cleared
    funding is credited only against a unique evidence reference with an
    audit event and journal — it records owner-attested funding evidence,
    it does not by itself prove provider balance (Step 1 checks that
    separately).

Run:
  python3 abs_v2_merged.py self-test
  python3 abs_v2_merged.py verify --rail paypal --destination a@b.com --amount-cents 500
  python3 abs_v2_merged.py serve --addr 127.0.0.1:8080

Secrets come from environment / secret storage only. Never paste them in chat.
"""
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
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HARD_MAX_PER_PAYOUT_CENTS = 2500      # $25 — env may lower, never raise
HARD_MAX_PER_DAY_CENTS = 10000        # $100
REPORT_TTL_SECONDS = 900
APPROVAL_TTL_SECONDS = 600
PLACEHOLDER_MARKERS = ("replace_me", "change-me", "changeme", "example", "your-", "xxx")
TERMINAL = {"SETTLED", "FAILED", "REJECTED", "RETURNED"}
RESERVE_HELD = {"DISPATCHING", "PENDING", "UNCERTAIN", "ESCALATED", "SETTLED"}

# PayPal Payouts webhook classification (developer.paypal.com event names).
# HELD is the real event (not ONHOLD); DENIED item exists; REVERSED is not
# currently subscribable and is handled defensively.
PAYPAL_SUCCEEDED_EVENTS = {"PAYMENT.PAYOUTS-ITEM.SUCCEEDED"}
PAYPAL_RELEASE_EVENTS = {
    "PAYMENT.PAYOUTS-ITEM.FAILED", "PAYMENT.PAYOUTS-ITEM.DENIED",
    "PAYMENT.PAYOUTS-ITEM.CANCELED", "PAYMENT.PAYOUTSBATCH.DENIED",
}
PAYPAL_RETURN_EVENTS = {
    "PAYMENT.PAYOUTS-ITEM.RETURNED", "PAYMENT.PAYOUTS-ITEM.REFUNDED",
    "PAYMENT.PAYOUTS-ITEM.REVERSED",
}
PAYPAL_NON_TERMINAL_EVENTS = {
    "PAYMENT.PAYOUTS-ITEM.HELD", "PAYMENT.PAYOUTS-ITEM.ONHOLD",
    "PAYMENT.PAYOUTS-ITEM.UNCLAIMED", "PAYMENT.PAYOUTS-ITEM.BLOCKED",
    "PAYMENT.PAYOUTSBATCH.PROCESSING", "PAYMENT.PAYOUTSBATCH.SUCCESS",
}
PAYPAL_KNOWN_EVENTS = (PAYPAL_SUCCEEDED_EVENTS | PAYPAL_RELEASE_EVENTS
                       | PAYPAL_RETURN_EVENTS | PAYPAL_NON_TERMINAL_EVENTS)
STRIPE_PAYOUT_EVENTS = {
    "payout.created", "payout.updated", "payout.paid", "payout.failed",
    "payout.canceled", "payout.reconciliation_completed",
}

# --- corrected intent store wiring -----------------------------------------
INTENT_TTL_SECONDS = 86400            # intent envelope lifetime; approval is 600s
CLEARED_ACCOUNT_ID = "abs_v2_treasury"
CARD_RAILS = {"CARD_NETWORK_TOKEN"}
PAYOUT_RAILS = {"PAYPAL_PAYOUT_V2", "ACH_RTP", "BASE_USDC_CCTP",
                "STRIPE_PAYOUT", "MOCK_PAYOUT"}
ALLOWED_INTENT_RAILS = CARD_RAILS | PAYOUT_RAILS
CARD_LINK_KEYS = {"token_ref", "par", "intent_id"}
PAYOUT_LINK_KEYS = {"intent_id", "approval_id", "provider_reference"}
INTENT_RAIL_BY_PROPOSAL_RAIL = {
    "paypal": "PAYPAL_PAYOUT_V2",
    "stripe": "STRIPE_PAYOUT",
    "mock": "MOCK_PAYOUT",            # self-test only; mock dispatch is gated
}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def parse_iso(s: str) -> datetime:
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:  # legacy/tampered naive values are treated as UTC
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def is_placeholder(v) -> bool:
    return not isinstance(v, str) or not v.strip() or any(
        m in v.lower() for m in PLACEHOLDER_MARKERS)


def money_str(cents: int) -> str:
    if not isinstance(cents, int) or isinstance(cents, bool):
        raise TypeError("cents must be an integer")
    return f"{Decimal(cents) / Decimal(100):.2f}"


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def dollars_to_minor(amount) -> int:
    """Strict money parsing: never silently round, never accept floats."""
    if isinstance(amount, (bool, float)):
        raise TypeError("amount must be str or Decimal, never float")
    if isinstance(amount, str) and len(amount.strip()) > 32:
        raise ValueError("amount string too long")
    try:
        dec = amount if isinstance(amount, Decimal) else Decimal(str(amount).strip())
    except (InvalidOperation, ValueError) as exc:
        raise ValueError(f"invalid amount: {amount!r}") from exc
    if not dec.is_finite():
        raise ValueError("amount must be finite")
    if dec < 0:
        raise ValueError("amount must not be negative")
    if dec > Decimal("1000000"):
        raise ValueError("amount unreasonably large")
    if -dec.as_tuple().exponent > 2:
        raise ValueError("amount has more than 2 decimal places; refusing to round money")
    try:
        return int(dec.quantize(Decimal("0.01")) * 100)
    except InvalidOperation as exc:
        raise ValueError(f"invalid amount: {amount!r}") from exc


@dataclass(frozen=True)
class ValidationResult:
    ok: bool
    reasons: list


def _parse_iso_utc(value):
    if not isinstance(value, str) or not value:
        return None
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(timezone.utc)


def validate_payment_intent(payload, *, proposed_amount_minor, proposed_currency,
                            proposed_merchant_id=None, proposed_domain=None,
                            proposed_recipient_id=None, expected_intent_id=None,
                            abs_v2_cleared_balance_minor=None,
                            reservation_active=False, human_approval_present=False,
                            now_utc=None) -> ValidationResult:
    """Fail-closed intent envelope validation (corrected harness logic).

    reservation_active / human_approval_present default False and, in the
    wired dispatch path, are set only from records verified inside the same
    transaction (reserve journal posted + exact approval row), never from
    bare caller attestation.
    """
    reasons = []
    now = now_utc or utcnow()
    if not isinstance(payload, dict):
        return ValidationResult(False, ["payload_not_object"])
    intent = payload.get("payment_intent")
    if not isinstance(intent, dict):
        return ValidationResult(False, ["missing_payment_intent_object"])

    intent_id = intent.get("intent_id")
    if not isinstance(intent_id, str) or not intent_id:
        reasons.append("missing_intent_id")
    elif expected_intent_id is not None and intent_id != expected_intent_id:
        reasons.append("intent_id_mismatch")

    rail = intent.get("rail")
    if rail not in ALLOWED_INTENT_RAILS:
        reasons.append(f"unsupported_rail:{rail}")
    if intent.get("status") != "ACTIVE":
        reasons.append(f"intent_not_active:{intent.get('status')}")
    expires_at = _parse_iso_utc(intent.get("expires_at"))
    if expires_at is None or expires_at <= now:
        reasons.append("intent_expired_or_invalid_timestamp")

    constraints = intent.get("constraints")
    if not isinstance(constraints, dict):
        reasons.append("constraints_not_object")
        constraints = {}
    gates = intent.get("authority_gates")
    if not isinstance(gates, dict):
        reasons.append("authority_gates_not_object")
        gates = {}
    recon = intent.get("reconciliation")
    if not isinstance(recon, dict):
        reasons.append("reconciliation_not_object")
        recon = {}
    if not isinstance(constraints.get("single_use"), bool):
        reasons.append("single_use_must_be_bool")

    amount_valid = _is_int(proposed_amount_minor)
    if not amount_valid:
        reasons.append("proposed_amount_must_be_int_minor")
    elif proposed_amount_minor <= 0:
        reasons.append("proposed_amount_must_be_positive")
    max_minor = constraints.get("max_amount_minor")
    if not _is_int(max_minor) or max_minor <= 0:
        reasons.append("invalid_intent_max_amount_minor")
    elif amount_valid and proposed_amount_minor > max_minor:
        reasons.append("amount_exceeds_intent_cap")
    if constraints.get("currency") != proposed_currency:
        reasons.append("currency_mismatch")

    if gates.get("aurora_may_submit") is not False:
        reasons.append("aurora_submit_must_be_false")
    if gates.get("require_abs_v2_reservation") is not True:
        reasons.append("abs_v2_reservation_required")
    if gates.get("require_human_approval_per_submit") is not True:
        reasons.append("human_approval_per_submit_required")
    if reservation_active is not True:
        reasons.append("missing_active_abs_v2_reservation")
    if human_approval_present is not True:
        reasons.append("missing_specific_human_approval")

    if recon.get("require_settlement_evidence") is not True:
        reasons.append("settlement_evidence_required")
    link_keys_raw = recon.get("link_keys")
    if not isinstance(link_keys_raw, (list, tuple, set)) or not all(
            isinstance(k, str) for k in link_keys_raw):
        reasons.append("link_keys_must_be_string_list")
        link_keys = set()
    else:
        link_keys = set(link_keys_raw)

    if rail in CARD_RAILS:
        if not CARD_LINK_KEYS.issubset(link_keys):
            reasons.append("missing_reconciliation_link_keys")
        if gates.get("executor_holds_cryptogram_material") is not True:
            reasons.append("executor_must_hold_cryptogram_material")
        binding = intent.get("token_binding")
        if not isinstance(binding, dict):
            reasons.append("token_binding_not_object")
            binding = {}
        if binding.get("token_status") != "ACTIVE":
            reasons.append("token_not_active")
        for field_name in ("token_ref", "par", "tsp", "trid"):
            if not isinstance(binding.get(field_name), str) or not binding[field_name]:
                reasons.append(f"missing_token_binding:{field_name}")
        for field_name, proposed in (("merchant_id", proposed_merchant_id),
                                     ("domain", proposed_domain)):
            bound = constraints.get(field_name)
            if not isinstance(bound, str) or not bound:
                reasons.append(f"missing_card_binding:{field_name}")
            elif proposed != bound:
                reasons.append(f"{field_name}_mismatch")
    elif rail in PAYOUT_RAILS:
        if not PAYOUT_LINK_KEYS.issubset(link_keys):
            reasons.append("missing_reconciliation_link_keys")
        if intent.get("token_binding"):
            reasons.append("payout_rail_cannot_carry_token_binding")
        if constraints.get("single_use") is not True:
            reasons.append("payout_intent_must_be_single_use")
        recipient = constraints.get("recipient_id")
        if not isinstance(recipient, str) or not recipient:
            reasons.append("missing_recipient_binding")
        elif proposed_recipient_id != recipient:
            reasons.append("recipient_id_mismatch")
        if _is_int(max_minor) and max_minor > HARD_MAX_PER_PAYOUT_CENTS:
            reasons.append("intent_cap_exceeds_payout_per_tx_cap")
        if amount_valid and proposed_amount_minor > HARD_MAX_PER_PAYOUT_CENTS:
            reasons.append("amount_exceeds_payout_per_tx_cap")
        if abs_v2_cleared_balance_minor is None:
            reasons.append("missing_abs_v2_cleared_balance")
        elif not _is_int(abs_v2_cleared_balance_minor) or abs_v2_cleared_balance_minor < 0:
            reasons.append("invalid_abs_v2_cleared_balance")
        elif amount_valid and abs_v2_cleared_balance_minor < proposed_amount_minor:
            reasons.append("insufficient_cleared_balance")

    return ValidationResult(ok=(len(reasons) == 0), reasons=reasons)


class AbsError(Exception):
    status = 400


class Conflict(AbsError):
    status = 409


class Forbidden(AbsError):
    status = 403


class NotFound(AbsError):
    status = 404


class RetryableWebhook(AbsError):
    """Verified event cannot be applied yet -> HTTP 503 so the provider
    redelivers; the inbox row stays pending for redrive_webhooks()."""
    status = 503


class DefiniteReject(Exception):
    """Provider definitely did not accept the payout (safe to release)."""


class AmbiguousOutcome(Exception):
    """Provider may have accepted; freeze and reconcile by read-back."""


@dataclass
class Config:
    db_path: str = field(default_factory=lambda: os.getenv("ABS_DB_PATH", "abs_v2.db"))
    owner_token: str = field(default_factory=lambda: os.getenv("ABS_OWNER_TOKEN", ""))
    live_enabled: bool = field(default_factory=lambda: os.getenv("ABS_LIVE_ENABLED", "false").lower() == "true")
    understand: bool = field(default_factory=lambda: os.getenv("ABS_I_UNDERSTAND_REAL_MONEY_MOVES", "false").lower() == "true")
    max_per_payout: int = HARD_MAX_PER_PAYOUT_CENTS
    max_per_day: int = HARD_MAX_PER_DAY_CENTS
    allowlist: dict = field(default_factory=dict)
    paypal_env: str = field(default_factory=lambda: os.getenv("PAYPAL_ENV", "sandbox").lower())
    paypal_client_id: str = field(default_factory=lambda: os.getenv("PAYPAL_CLIENT_ID", ""))
    paypal_secret: str = field(default_factory=lambda: os.getenv("PAYPAL_CLIENT_SECRET", ""))
    paypal_webhook_id: str = field(default_factory=lambda: os.getenv("PAYPAL_WEBHOOK_ID", ""))
    paypal_sender_email: str = field(default_factory=lambda: os.getenv("PAYPAL_SENDER_EMAIL", ""))
    stripe_secret_key: str = field(default_factory=lambda: os.getenv("STRIPE_SECRET_KEY", ""))
    stripe_webhook_secret: str = field(default_factory=lambda: os.getenv("STRIPE_WEBHOOK_SECRET", ""))

    def __post_init__(self):
        # Direct construction must not bypass hard caps or live gates:
        # caps clamp to hard ceilings; gates open only on boolean True
        # or an explicit env-style true string.
        self.max_per_payout = max(1, min(
            self.max_per_payout if _is_int(self.max_per_payout)
            else HARD_MAX_PER_PAYOUT_CENTS, HARD_MAX_PER_PAYOUT_CENTS))
        self.max_per_day = max(1, min(
            self.max_per_day if _is_int(self.max_per_day)
            else HARD_MAX_PER_DAY_CENTS, HARD_MAX_PER_DAY_CENTS))
        for attr in ("live_enabled", "understand"):
            value = getattr(self, attr)
            setattr(self, attr, value is True or (
                isinstance(value, str)
                and value.strip().lower() in ("true", "1", "yes")))
        self.paypal_env = str(self.paypal_env or "").strip().lower()
        for env_name, attr, hard in (
            ("ABS_MAX_PER_PAYOUT_CENTS", "max_per_payout", HARD_MAX_PER_PAYOUT_CENTS),
            ("ABS_MAX_PER_DAY_CENTS", "max_per_day", HARD_MAX_PER_DAY_CENTS),
        ):
            raw = os.getenv(env_name, "")
            if raw:
                try:
                    setattr(self, attr, max(1, min(int(raw), hard)))
                except ValueError:
                    pass
        if not self.allowlist:
            self.allowlist = {
                "paypal": {x.strip().lower() for x in os.getenv("ABS_ALLOWLIST_PAYPAL", "").split(",") if x.strip()},
                "stripe": {x.strip() for x in os.getenv("ABS_ALLOWLIST_STRIPE", "").split(",") if x.strip()},
            }
        # Normalize + drop placeholders so REPLACE_ME can never be an
        # allowlisted destination.
        normalized = {}
        for rail, dests in (self.allowlist or {}).items():
            clean = set()
            for d in dests or set():
                placeholder_dest = d.strip().lower() in (
                    "replace_me", "change-me", "changeme", "example") or \
                    d.strip().lower().startswith(("replace_me", "your-"))
                if isinstance(d, str) and d.strip() and not placeholder_dest:
                    clean.add(d.strip().lower() if rail == "paypal" else d.strip())
            normalized[str(rail).strip().lower()] = clean
        self.allowlist = normalized

    def destination_allowed(self, rail: str, destination: str) -> bool:
        allowed = self.allowlist.get(rail, set())
        key = destination.strip().lower() if rail == "paypal" else destination.strip()
        return key in allowed

    def live_gates_open(self) -> bool:
        return self.live_enabled and self.understand


SCHEMA = """
CREATE TABLE IF NOT EXISTS proposals(
  id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE, intent_hash TEXT NOT NULL,
  rail TEXT NOT NULL, destination TEXT NOT NULL, amount_cents INTEGER NOT NULL CHECK(amount_cents>0),
  currency TEXT NOT NULL DEFAULT 'USD', status TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 0,
  provider_ref TEXT, last_reason TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL, dispatched_at TEXT);
CREATE TABLE IF NOT EXISTS verify_reports(
  id TEXT PRIMARY KEY, proposal_id TEXT NOT NULL, rail TEXT NOT NULL, decision TEXT NOT NULL,
  checks_json TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS approvals(
  id TEXT PRIMARY KEY, proposal_id TEXT NOT NULL UNIQUE, intent_hash TEXT NOT NULL,
  report_id TEXT NOT NULL, nonce TEXT NOT NULL UNIQUE, expires_at TEXT NOT NULL,
  consumed_at TEXT, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS ledger_journals(
  id TEXT PRIMARY KEY, proposal_id TEXT NOT NULL, kind TEXT NOT NULL,
  created_at TEXT NOT NULL, UNIQUE(proposal_id, kind));
CREATE TABLE IF NOT EXISTS ledger_lines(
  id INTEGER PRIMARY KEY AUTOINCREMENT, journal_id TEXT NOT NULL REFERENCES ledger_journals(id),
  account TEXT NOT NULL, debit_cents INTEGER NOT NULL DEFAULT 0, credit_cents INTEGER NOT NULL DEFAULT 0,
  currency TEXT NOT NULL DEFAULT 'USD',
  CHECK((debit_cents>0 AND credit_cents=0) OR (credit_cents>0 AND debit_cents=0)));
CREATE TABLE IF NOT EXISTS jobs(
  id INTEGER PRIMARY KEY AUTOINCREMENT, proposal_id TEXT NOT NULL, kind TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'QUEUED', attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 8, run_at REAL NOT NULL,
  locked_by TEXT, lease_token TEXT, locked_at REAL, last_error TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS webhook_inbox(
  id INTEGER PRIMARY KEY AUTOINCREMENT, provider TEXT NOT NULL, event_id TEXT NOT NULL,
  event_type TEXT NOT NULL, payload_hash TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'RECEIVED',
  error TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
  raw_json TEXT, attempts INTEGER NOT NULL DEFAULT 0,
  UNIQUE(provider, event_id));
CREATE TABLE IF NOT EXISTS audit_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, event_type TEXT NOT NULL, entity_id TEXT NOT NULL,
  payload_json TEXT NOT NULL, prev_hash TEXT NOT NULL UNIQUE, event_hash TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS payment_intents(
  intent_id TEXT PRIMARY KEY, payload_json TEXT NOT NULL, rail TEXT,
  single_use INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL DEFAULT 'ACTIVE',
  consumed_at TEXT, consumed_by_approval_id TEXT,
  reserved_amount_minor INTEGER NOT NULL DEFAULT 0 CHECK(reserved_amount_minor>=0),
  account_id TEXT, recipient_id TEXT, provider_reference TEXT,
  settled_at TEXT, released_at TEXT);
CREATE TABLE IF NOT EXISTS intent_approvals(
  approval_id TEXT PRIMARY KEY, intent_id TEXT NOT NULL, rail TEXT NOT NULL,
  amount_minor INTEGER NOT NULL CHECK(amount_minor>0), used_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cleared_balances(
  account_id TEXT PRIMARY KEY,
  cleared_balance_minor INTEGER NOT NULL CHECK(cleared_balance_minor>=0));
CREATE INDEX IF NOT EXISTS idx_proposals_provider_ref ON proposals(provider_ref);
CREATE INDEX IF NOT EXISTS idx_proposals_status ON proposals(status);
CREATE INDEX IF NOT EXISTS idx_jobs_due ON jobs(status, run_at);
CREATE INDEX IF NOT EXISTS idx_webhook_inbox_status ON webhook_inbox(status);
CREATE TABLE IF NOT EXISTS cleared_funding(
  evidence_ref TEXT PRIMARY KEY, account_id TEXT NOT NULL,
  amount_minor INTEGER NOT NULL CHECK(amount_minor>0),
  source TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
"""


class Store:
    def __init__(self, path: str):
        if not isinstance(path, str) or not path or path == ":memory:":
            raise ValueError("ABS_DB_PATH must be a durable file path "
                             "(:memory: would lose the ledger between connections)")
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
        self.path = path
        self._lock = threading.Lock()
        conn = self.connect()
        try:
            conn.executescript(SCHEMA)
            # Migration: durable raw payload + attempt count for redrive.
            cols = {r[1] for r in conn.execute("PRAGMA table_info(webhook_inbox)")}
            if "raw_json" not in cols:
                conn.execute("ALTER TABLE webhook_inbox ADD COLUMN raw_json TEXT")
            if "attempts" not in cols:
                conn.execute("ALTER TABLE webhook_inbox ADD COLUMN"
                             " attempts INTEGER NOT NULL DEFAULT 0")
            conn.commit()
        finally:
            conn.close()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=10000")
        return conn

    def tx(self):
        """BEGIN IMMEDIATE transaction context manager (serialized writers)."""
        store = self

        class _Tx:
            def __enter__(self):
                self.conn = store.connect()
                try:
                    self.conn.execute("BEGIN IMMEDIATE")
                except Exception:
                    self.conn.close()
                    raise
                return self.conn

            def __exit__(self, exc_type, exc, tb):
                try:
                    self.conn.execute("ROLLBACK" if exc_type else "COMMIT")
                finally:
                    self.conn.close()
                return False

        return _Tx()


def audit(conn, event_type: str, entity_id: str, payload: dict) -> None:
    row = conn.execute("SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1").fetchone()
    prev = row["event_hash"] if row else "0" * 64
    body = canonical(payload)
    event_hash = sha256_hex(f"{prev}|{event_type}|{entity_id}|{body}")
    conn.execute(
        "INSERT INTO audit_events(event_type,entity_id,payload_json,prev_hash,event_hash,created_at)"
        " VALUES(?,?,?,?,?,?)",
        (event_type, entity_id, body, prev, event_hash, iso(utcnow())),
    )


def verify_audit_chain(store: Store) -> bool:
    conn = store.connect()
    try:
        prev = "0" * 64
        for row in conn.execute("SELECT * FROM audit_events ORDER BY id ASC"):
            if row["prev_hash"] != prev:
                return False
            expect = sha256_hex(f"{prev}|{row['event_type']}|{row['entity_id']}|{row['payload_json']}")
            if expect != row["event_hash"]:
                return False
            prev = row["event_hash"]
        return True
    finally:
        conn.close()


def post_journal(conn, proposal_id: str, kind: str, lines: list) -> bool:
    """Exactly-once balanced journal. Returns False if already posted."""
    if not isinstance(lines, (list, tuple)) or not lines:
        raise AbsError(f"journal {kind} needs at least one line")
    for line in lines:
        if (not isinstance(line, (list, tuple)) or len(line) != 3
                or not isinstance(line[0], str) or not line[0]
                or not _is_int(line[1]) or not _is_int(line[2])
                or line[1] < 0 or line[2] < 0
                or (line[1] > 0) == (line[2] > 0)):
            raise AbsError(f"invalid journal line in {kind}: {line!r}")
    total_d = sum(l[1] for l in lines)
    total_c = sum(l[2] for l in lines)
    if total_d <= 0 or total_d != total_c:
        raise AbsError(f"unbalanced journal {kind}: debit={total_d} credit={total_c}")
    journal_id = f"jrn_{kind}_{proposal_id}"
    cur = conn.execute(
        "INSERT OR IGNORE INTO ledger_journals(id,proposal_id,kind,created_at) VALUES(?,?,?,?)",
        (journal_id, proposal_id, kind, iso(utcnow())),
    )
    if cur.rowcount == 0:
        existing = sorted(
            (r["account"], r["debit_cents"], r["credit_cents"])
            for r in conn.execute(
                "SELECT account,debit_cents,credit_cents FROM ledger_lines"
                " WHERE journal_id=?", (journal_id,)))
        if existing != sorted((a, d, c) for a, d, c in lines):
            raise Conflict(f"journal {kind} for {proposal_id} already posted"
                           " with different lines; frozen for reconciliation")
        return False
    for account, debit, credit in lines:
        conn.execute(
            "INSERT INTO ledger_lines(journal_id,account,debit_cents,credit_cents) VALUES(?,?,?,?)",
            (journal_id, account, debit, credit),
        )
    return True


def trial_balance(store: Store) -> int:
    conn = store.connect()
    try:
        row = conn.execute(
            "SELECT COALESCE(SUM(debit_cents-credit_cents),0) AS b FROM ledger_lines"
        ).fetchone()
        return int(row["b"])
    finally:
        conn.close()


def make_payout_intent_payload(proposal_id: str, proposal_rail: str, destination: str,
                               amount_cents: int, currency: str = "USD",
                               now: datetime = None) -> dict:
    """Intent envelope for a proposal: exact recipient, amount as cap, single-use."""
    now = now or utcnow()
    return {"payment_intent": {
        "intent_id": proposal_id,
        "rail": INTENT_RAIL_BY_PROPOSAL_RAIL[proposal_rail],
        "status": "ACTIVE",
        "expires_at": iso(now + timedelta(seconds=INTENT_TTL_SECONDS)),
        "constraints": {
            "currency": currency,
            "max_amount_minor": amount_cents,
            "single_use": True,
            "recipient_id": destination,
        },
        "authority_gates": {
            "aurora_may_propose": True,
            "aurora_may_submit": False,
            "require_abs_v2_reservation": True,
            "require_human_approval_per_submit": True,
            "executor_holds_cryptogram_material": False,
        },
        "reconciliation": {
            "require_settlement_evidence": True,
            "link_keys": ["intent_id", "approval_id", "provider_reference"],
        },
    }}


class IntentLedgerStore:
    """Corrected intent store, sharing the ABS Store DB and transactions.

    All *_in_tx methods run inside the caller's BEGIN IMMEDIATE transaction
    and never commit/roll back themselves, so intent consumption, approval
    consumption, cap debit, reserve journal, and cleared-funds debit are
    one atomic unit. Standalone wrappers open their own transaction.
    """

    def __init__(self, store: Store):
        self.store = store
        with store.tx() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO cleared_balances(account_id,cleared_balance_minor)"
                " VALUES(?,0)", (CLEARED_ACCOUNT_ID,))

    # -- insert (insert-only; a consumed intent can never be replaced) -----
    def insert_intent_in_tx(self, conn, intent_id: str, payload: dict,
                            single_use: bool = True) -> None:
        intent = payload.get("payment_intent") if isinstance(payload, dict) else None
        if not isinstance(intent, dict):
            raise AbsError("payload missing payment_intent object")
        if intent.get("intent_id") != intent_id:
            raise AbsError("payload intent_id does not match row intent_id")
        constraints = intent.get("constraints")
        if not isinstance(constraints, dict) or constraints.get("single_use") is not single_use:
            raise AbsError("payload constraints.single_use does not match store single_use")
        try:
            conn.execute(
                "INSERT INTO payment_intents(intent_id,payload_json,rail,single_use)"
                " VALUES(?,?,?,?)",
                (intent_id, json.dumps(payload), intent.get("rail"),
                 1 if single_use else 0))
        except sqlite3.IntegrityError as exc:
            raise Conflict(f"intent already exists, refusing to replace: {intent_id}") from exc

    def insert_intent(self, intent_id: str, payload: dict, single_use: bool = True) -> None:
        with self.store.tx() as conn:
            self.insert_intent_in_tx(conn, intent_id, payload, single_use)

    # -- cleared funds -------------------------------------------------------
    def cleared_balance_in_tx(self, conn, account_id: str = CLEARED_ACCOUNT_ID):
        row = conn.execute(
            "SELECT cleared_balance_minor FROM cleared_balances WHERE account_id=?",
            (account_id,)).fetchone()
        return int(row["cleared_balance_minor"]) if row else None

    def cleared_balance(self, account_id: str = CLEARED_ACCOUNT_ID):
        conn = self.store.connect()
        try:
            return self.cleared_balance_in_tx(conn, account_id)
        finally:
            conn.close()

    def get_intent(self, intent_id: str):
        conn = self.store.connect()
        try:
            row = conn.execute(
                "SELECT * FROM payment_intents WHERE intent_id=?", (intent_id,)).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    # -- consume (dispatch gate) ---------------------------------------------
    def consume_in_tx(self, conn, intent_id: str, *, approval_id: str,
                      proposed_amount_minor: int, proposed_currency: str,
                      proposed_recipient_id: str = None,
                      proposed_merchant_id: str = None, proposed_domain: str = None,
                      account_id: str = CLEARED_ACCOUNT_ID,
                      reservation_active: bool = False,
                      human_approval_present: bool = False,
                      now_utc: datetime = None) -> ValidationResult:
        if not isinstance(approval_id, str) or not approval_id:
            return ValidationResult(False, ["missing_approval_id"])
        now = now_utc or utcnow()
        row = conn.execute(
            "SELECT payload_json,single_use,consumed_at,status FROM payment_intents"
            " WHERE intent_id=?", (intent_id,)).fetchone()
        if row is None:
            return ValidationResult(False, ["intent_not_found"])
        if row["consumed_at"] is not None:
            return ValidationResult(False, ["intent_already_consumed"])
        if row["status"] != "ACTIVE":
            return ValidationResult(False, [f"intent_not_active_state:{row['status']}"])
        if conn.execute("SELECT 1 FROM intent_approvals WHERE approval_id=?",
                        (approval_id,)).fetchone():
            return ValidationResult(False, ["approval_already_used"])
        try:
            payload = json.loads(row["payload_json"])
        except (json.JSONDecodeError, TypeError):
            return ValidationResult(False, ["corrupt_intent_payload"])

        cleared = self.cleared_balance_in_tx(conn, account_id) if account_id else None
        result = validate_payment_intent(
            payload, proposed_amount_minor=proposed_amount_minor,
            proposed_currency=proposed_currency,
            proposed_merchant_id=proposed_merchant_id,
            proposed_domain=proposed_domain,
            proposed_recipient_id=proposed_recipient_id,
            expected_intent_id=intent_id,
            abs_v2_cleared_balance_minor=cleared,
            reservation_active=reservation_active,
            human_approval_present=human_approval_present, now_utc=now)
        if not result.ok:
            return result

        rail = payload["payment_intent"]["rail"]
        if rail in PAYOUT_RAILS:
            day_total = conn.execute(
                "SELECT COALESCE(SUM(amount_minor),0) AS s FROM intent_approvals"
                " WHERE date(used_at)=date(?) AND rail IN (%s)"
                % ",".join("?" * len(PAYOUT_RAILS)),
                (now.isoformat(), *sorted(PAYOUT_RAILS))).fetchone()["s"]
            if int(day_total) + proposed_amount_minor > HARD_MAX_PER_DAY_CENTS:
                return ValidationResult(False, ["payout_daily_cap_exceeded"])
            cur = conn.execute(
                "UPDATE cleared_balances SET cleared_balance_minor=cleared_balance_minor-?"
                " WHERE account_id=? AND cleared_balance_minor>=?",
                (proposed_amount_minor, account_id, proposed_amount_minor))
            if cur.rowcount != 1:
                return ValidationResult(False, ["insufficient_cleared_balance_race"])

        conn.execute(
            "INSERT INTO intent_approvals(approval_id,intent_id,rail,amount_minor,used_at)"
            " VALUES(?,?,?,?,?)",
            (approval_id, intent_id, rail, proposed_amount_minor, now.isoformat()))
        if row["single_use"]:
            cur = conn.execute(
                "UPDATE payment_intents SET consumed_at=?,consumed_by_approval_id=?,"
                "reserved_amount_minor=?,status='RESERVED',account_id=?,recipient_id=?"
                " WHERE intent_id=? AND consumed_at IS NULL AND status='ACTIVE'",
                (now.isoformat(), approval_id, proposed_amount_minor,
                 account_id, proposed_recipient_id, intent_id))
            if cur.rowcount != 1:
                return ValidationResult(False, ["intent_consume_race_lost"])
        else:
            conn.execute(
                "UPDATE payment_intents SET reserved_amount_minor=reserved_amount_minor+?"
                " WHERE intent_id=? AND status='ACTIVE'",
                (proposed_amount_minor, intent_id))
        audit(conn, "INTENT_CONSUMED", intent_id,
              {"approval_id": approval_id, "amount_minor": proposed_amount_minor,
               "rail": rail})
        return ValidationResult(True, [])

    def consume_and_validate(self, intent_id: str, **kw) -> ValidationResult:
        try:
            with self.store.tx() as conn:
                result = self.consume_in_tx(conn, intent_id, **kw)
                if not result.ok:
                    raise _RollbackTx(result)
                return result
        except _RollbackTx as e:
            return e.result

    # -- terminal transitions --------------------------------------------------
    def transition_in_tx(self, conn, intent_id: str, approval_id: str, *, action: str,
                         provider_reference: str = None,
                         now_utc: datetime = None) -> ValidationResult:
        """RESERVED -> RELEASED (funds back) or SETTLED (reference recorded);
        SETTLED -> RETURNED (provider returned/refunded after settlement,
        cleared funds re-credited exactly once).

        Missing row = legacy proposal dispatched before wiring; reported as
        ok with a marker so its journal can still close exactly once.
        Already in the target state = idempotent ok. Anything else freezes.
        """
        now = now_utc or utcnow()
        if action not in ("release", "settle", "reverse"):
            return ValidationResult(False, [f"unknown_transition_action:{action}"])
        if action == "settle" and (not isinstance(provider_reference, str)
                                   or not provider_reference):
            return ValidationResult(False, ["missing_provider_reference"])
        row = conn.execute(
            "SELECT status,consumed_by_approval_id,reserved_amount_minor,account_id,rail"
            " FROM payment_intents WHERE intent_id=?", (intent_id,)).fetchone()
        if row is None:
            return ValidationResult(True, ["legacy_no_intent_row"])
        target = {"release": "RELEASED", "settle": "SETTLED",
                  "reverse": "RETURNED"}[action]
        if row["status"] == target:
            return ValidationResult(True, ["already_" + target.lower()])
        required = "SETTLED" if action == "reverse" else "RESERVED"
        if row["status"] != required:
            return ValidationResult(False, [f"intent_not_{required.lower()}:{row['status']}"])
        if not approval_id:
            return ValidationResult(False, ["missing_approval_id"])
        if row["consumed_by_approval_id"] != approval_id:
            return ValidationResult(False, ["approval_id_mismatch"])
        if action in ("release", "reverse"):
            if row["rail"] in PAYOUT_RAILS and row["account_id"] and row["reserved_amount_minor"]:
                conn.execute(
                    "INSERT OR IGNORE INTO cleared_balances"
                    "(account_id,cleared_balance_minor) VALUES(?,0)",
                    (row["account_id"],))
                conn.execute(
                    "UPDATE cleared_balances SET cleared_balance_minor=cleared_balance_minor+?"
                    " WHERE account_id=?",
                    (row["reserved_amount_minor"], row["account_id"]))
            cur = conn.execute(
                f"UPDATE payment_intents SET status='{target}',released_at=?"
                f" WHERE intent_id=? AND status='{required}'",
                (now.isoformat(), intent_id))
        else:
            cur = conn.execute(
                "UPDATE payment_intents SET status='SETTLED',settled_at=?,provider_reference=?"
                " WHERE intent_id=? AND status='RESERVED'",
                (now.isoformat(), provider_reference, intent_id))
        if cur.rowcount != 1:
            return ValidationResult(False, ["transition_race_lost"])
        audit(conn, "INTENT_" + target, intent_id,
              {"approval_id": approval_id, "provider_reference": provider_reference})
        return ValidationResult(True, [])

    def release_reservation(self, intent_id: str, approval_id: str) -> ValidationResult:
        try:
            with self.store.tx() as conn:
                result = self.transition_in_tx(conn, intent_id, approval_id, action="release")
                if not result.ok:
                    raise _RollbackTx(result)
                return result
        except _RollbackTx as e:
            return e.result

    def mark_settled(self, intent_id: str, approval_id: str,
                     provider_reference: str) -> ValidationResult:
        try:
            with self.store.tx() as conn:
                result = self.transition_in_tx(
                    conn, intent_id, approval_id, action="settle",
                    provider_reference=provider_reference)
                if not result.ok:
                    raise _RollbackTx(result)
                return result
        except _RollbackTx as e:
            return e.result


class _RollbackTx(Exception):
    """Carries a failed ValidationResult out of a tx so it rolls back."""

    def __init__(self, result: ValidationResult):
        super().__init__(",".join(result.reasons))
        self.result = result


# ---------------------------------------------------------------------------
# Providers
# ---------------------------------------------------------------------------

@dataclass
class ProviderStatus:
    status: str            # VERIFIED | FAILED | RETURNED | PENDING | UNKNOWN
    amount_cents: int
    currency: str
    destination: str
    reason: str = ""
    provider_ref: str = ""


def http_json(method, url, headers=None, body=None, form=None, timeout=20):
    data = None
    hdrs = {"Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        hdrs["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = json.dumps(body).encode()
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read((1 << 20) + 1)
            if len(raw) > (1 << 20):
                raise AmbiguousOutcome("provider response too large; outcome uncertain")
            try:
                return resp.status, json.loads(raw) if raw else {}
            except json.JSONDecodeError as e:
                raise AmbiguousOutcome(
                    "provider returned non-JSON; outcome uncertain") from e
    except urllib.error.HTTPError as e:
        raw = e.read(1 << 20)
        try:
            return e.code, json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            return e.code, {"raw": raw[:500].decode("utf-8", "replace")}
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise AmbiguousOutcome(f"network outcome uncertain: {e}") from e


class PayPalProvider:
    rail = "paypal"

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.base = "https://api-m.paypal.com" if cfg.paypal_env == "live" else "https://api-m.sandbox.paypal.com"
        self._token = None
        self._token_exp = 0.0
        self._lock = threading.Lock()

    def _auth_header(self):
        import base64
        raw = f"{self.cfg.paypal_client_id}:{self.cfg.paypal_secret}".encode()
        return "Basic " + base64.b64encode(raw).decode()

    def token(self, force=False):
        with self._lock:
            if not force and self._token and time.monotonic() < self._token_exp - 60:
                return self._token
            status, data = http_json(
                "POST", self.base + "/v1/oauth2/token",
                headers={"Authorization": self._auth_header()},
                form={"grant_type": "client_credentials"},
            )
            if (status != 200 or not isinstance(data, dict)
                    or not isinstance(data.get("access_token"), str)
                    or not data["access_token"]):
                raise DefiniteReject(f"paypal oauth failed http={status}")
            self._token = data["access_token"]
            try:
                expires = int(data.get("expires_in", 32400))
            except (TypeError, ValueError):
                expires = 32400
            self._token_exp = time.monotonic() + max(60, min(expires, 86400))
            return self._token

    def _call(self, method, path, body=None, extra=None):
        headers = {"Authorization": f"Bearer {self.token()}"}
        if extra:
            headers.update(extra)
        return http_json(method, self.base + path, headers=headers, body=body)

    def verify_readonly(self, proposal, store) -> list:
        cfg = self.cfg
        checks = []
        def add(name, status, detail):
            checks.append({"name": name, "status": status, "detail": detail})
        add("paypal_env_live", "pass" if cfg.paypal_env == "live" else "fail",
            f"PAYPAL_ENV={cfg.paypal_env}")
        add("paypal_credentials_present",
            "pass" if not is_placeholder(cfg.paypal_client_id) and not is_placeholder(cfg.paypal_secret) else "fail",
            "client id/secret in env (values never shown)")
        add("paypal_webhook_id_present",
            "pass" if not is_placeholder(cfg.paypal_webhook_id) else "fail", "PAYPAL_WEBHOOK_ID")
        add("sender_email_configured",
            "pass" if cfg.paypal_sender_email else "fail", "PAYPAL_SENDER_EMAIL")
        if cfg.paypal_sender_email:
            same = cfg.paypal_sender_email.strip().lower() == proposal["destination"].strip().lower()
            add("sender_distinct_from_recipient", "fail" if same else "manual",
                "identical strings fail; different strings are not verified identity")
        if any(c["status"] == "fail" for c in checks):
            add("paypal_oauth", "fail", "not attempted: config incomplete")
            add("sender_balance_covers", "manual", "no provider evidence yet")
            add("recipient_confirmed", "manual", "no provider evidence yet")
            return checks
        try:
            self.token()
            add("paypal_oauth", "pass", "provider issued access token (read-only)")
        except Exception as e:
            add("paypal_oauth", "fail", str(e)[:200])
            add("sender_balance_covers", "manual", "oauth failed")
            add("recipient_confirmed", "manual", "oauth failed")
            return checks
        # Balance: provider evidence only if the reporting endpoint answers.
        try:
            status, data = self._call("GET", "/v1/reporting/balances?currency_code=USD")
            bal = None
            balances = data.get("balances", []) if isinstance(data, dict) else []
            for b in balances if isinstance(balances, list) else []:
                if isinstance(b, dict) and b.get("currency") == "USD":
                    total = b.get("total_balance")
                    bal = dollars_to_minor(str(
                        total.get("value", "0") if isinstance(total, dict) else "0"))
            if status == 200 and bal is not None:
                need = proposal["amount_cents"] + 25  # amount + fee buffer
                add("sender_balance_covers", "pass" if bal >= need else "fail",
                    f"provider balance {bal}c, need >= {need}c incl. fee buffer")
            else:
                add("sender_balance_covers", "manual",
                    f"balances endpoint http={status}; attestation is not proof of funds")
        except Exception:
            add("sender_balance_covers", "manual", "balances read unavailable; not proof of funds")
        add("recipient_confirmed",
            "pass" if prior_settled(store, "paypal", proposal["destination"]) else "manual",
            "prior settled payout to this recipient" if prior_settled(store, "paypal", proposal["destination"])
            else "no provider read confirms someone else's account")
        return checks

    def create_payout(self, proposal) -> str:
        payload = {
            "sender_batch_header": {
                "sender_batch_id": proposal["idempotency_key"],
                "email_subject": "You have a payout!",
            },
            "items": [{
                "recipient_type": "EMAIL",
                "receiver": proposal["destination"],
                "amount": {"value": money_str(proposal["amount_cents"]), "currency": "USD"},
                "sender_item_id": proposal["id"],
            }],
        }
        status, data = self._call("POST", "/v1/payments/payouts", body=payload,
                                  extra={"PayPal-Request-Id": proposal["idempotency_key"]})
        header = data.get("batch_header") if isinstance(data, dict) else None
        batch_id = header.get("payout_batch_id") if isinstance(header, dict) else None
        if status in (200, 201) and isinstance(batch_id, str) and batch_id:
            return batch_id
        if status in (200, 201):
            raise AmbiguousOutcome("paypal accepted without batch id; reconcile manually")
        if status >= 500 or status in (408, 409, 425, 429):
            raise AmbiguousOutcome(f"paypal create http={status}; outcome uncertain")
        raise DefiniteReject(f"paypal create rejected http={status}")

    def get_status(self, proposal) -> ProviderStatus:
        ref = proposal["provider_ref"]
        if not ref:
            raise AmbiguousOutcome("no provider_ref recorded; manual reconciliation required")
        try:
            status, data = self._call("GET", f"/v1/payments/payouts/{urllib.parse.quote(ref, safe='')}")
        except DefiniteReject as e:
            raise AmbiguousOutcome(f"paypal read-back auth failed: {e}") from e
        if status != 200 or not isinstance(data, dict):
            raise AmbiguousOutcome(f"paypal read-back http={status}")
        header = data.get("batch_header")
        batch = header.get("batch_status", "") if isinstance(header, dict) else ""
        items = data.get("items") or []
        if not isinstance(items, list):
            raise AmbiguousOutcome("paypal read-back items malformed")
        def _sender(i):
            pi = i.get("payout_item") if isinstance(i, dict) else None
            return pi.get("sender_item_id") if isinstance(pi, dict) else None
        item = next((i for i in items if _sender(i) == proposal["id"]), None)
        if item is None:
            return ProviderStatus("UNKNOWN", -1, "", "", "item not found in batch")
        item_status = item.get("transaction_status", "")
        payout_item = item.get("payout_item")
        if not isinstance(payout_item, dict):
            payout_item = {}
        amt = payout_item.get("amount")
        if not isinstance(amt, dict):
            amt = {}
        dest = payout_item.get("receiver", "")
        if not isinstance(dest, str):
            dest = ""
        try:
            cents = dollars_to_minor(str(amt.get("value", "0")))
        except ValueError:
            return ProviderStatus("UNKNOWN", -1, "", dest,
                                  "unparseable provider amount; escalate",
                                  provider_ref=ref)
        if batch == "SUCCESS" and item_status == "SUCCESS":
            st = "VERIFIED"
        elif item_status in ("RETURNED", "REFUNDED", "REVERSED"):
            st = "RETURNED"  # money came back; reverse/release, never ignore
        elif batch in ("DENIED", "CANCELED") or item_status in ("FAILED", "DENIED", "CANCELED"):
            st = "FAILED"
        else:
            # PENDING / PROCESSING / UNCLAIMED / HELD / BLOCKED / ONHOLD:
            # not settled and not definitively failed — reservation stays
            # held; releasing here would risk double-pay if it later pays.
            st = "PENDING"
        return ProviderStatus(st, cents, amt.get("currency", ""), dest,
                              f"batch={batch} item={item_status}", provider_ref=ref)

    def verify_webhook(self, headers: dict, body: bytes) -> dict:
        """Definitive failure -> Forbidden (403). Transient provider/config
        failure -> RetryableWebhook (503) so PayPal redelivers instead of
        the event being dropped as if the signature were invalid."""
        try:
            event = json.loads(body.decode())
        except (ValueError, UnicodeDecodeError) as e:
            raise Forbidden("paypal webhook body is not JSON") from e
        if not isinstance(event, dict):
            raise Forbidden("paypal webhook event is not an object")
        h = {str(k).lower(): v for k, v in headers.items()}
        required = ["paypal-auth-algo", "paypal-cert-url", "paypal-transmission-id",
                    "paypal-transmission-sig", "paypal-transmission-time"]
        if any(not h.get(k) for k in required):
            raise Forbidden("paypal webhook signature headers missing")
        if is_placeholder(self.cfg.paypal_webhook_id):
            raise RetryableWebhook("PAYPAL_WEBHOOK_ID not configured")
        try:
            status, data = self._call("POST", "/v1/notifications/verify-webhook-signature", body={
                "auth_algo": h["paypal-auth-algo"], "cert_url": h["paypal-cert-url"],
                "transmission_id": h["paypal-transmission-id"],
                "transmission_sig": h["paypal-transmission-sig"],
                "transmission_time": h["paypal-transmission-time"],
                "webhook_id": self.cfg.paypal_webhook_id, "webhook_event": event,
            })
        except (DefiniteReject, AmbiguousOutcome) as e:
            raise RetryableWebhook(f"paypal webhook verification unavailable: {e}") from e
        if status >= 500 or status in (408, 425, 429):
            raise RetryableWebhook(f"paypal verification http={status}")
        if not isinstance(data, dict) or "verification_status" not in data:
            raise RetryableWebhook("malformed paypal verification response")
        if status != 200 or data.get("verification_status") != "SUCCESS":
            raise Forbidden("paypal webhook signature invalid")
        return event


class StripeProvider:
    rail = "stripe"

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.base = "https://api.stripe.com"

    def _call(self, method, path, form=None, extra=None):
        headers = {"Authorization": f"Bearer {self.cfg.stripe_secret_key}"}
        if extra:
            headers.update(extra)
        return http_json(method, self.base + path, headers=headers, form=form)

    def verify_readonly(self, proposal, store) -> list:
        cfg = self.cfg
        checks = []
        def add(name, status, detail):
            checks.append({"name": name, "status": status, "detail": detail})
        live_key = cfg.stripe_secret_key.startswith("sk_live_")
        add("stripe_live_key", "pass" if live_key else "fail",
            "sk_live_ required for live; test keys never settle real money")
        add("stripe_webhook_secret_present",
            "pass" if not is_placeholder(cfg.stripe_webhook_secret) else "fail", "STRIPE_WEBHOOK_SECRET")
        if not live_key:
            add("stripe_balance_covers", "manual", "no live key")
            add("recipient_confirmed", "manual", "no live key")
            return checks
        try:
            status, data = self._call("GET", "/v1/balance")
            avail = 0
            available = data.get("available", []) if isinstance(data, dict) else []
            for b in available if isinstance(available, list) else []:
                if isinstance(b, dict) and b.get("currency") == "usd" and _is_int(b.get("amount")):
                    avail = b["amount"]
            if status == 200:
                add("stripe_balance_covers",
                    "pass" if avail >= proposal["amount_cents"] else "fail",
                    f"provider available {avail}c")
            else:
                add("stripe_balance_covers", "manual", f"balance read http={status}")
        except Exception:
            add("stripe_balance_covers", "manual", "balance read unavailable")
        add("recipient_confirmed",
            "pass" if prior_settled(store, "stripe", proposal["destination"]) else "manual",
            "prior settled payout to this destination" if prior_settled(store, "stripe", proposal["destination"])
            else "destination ownership not provider-verified")
        return checks

    def create_payout(self, proposal) -> str:
        status, data = self._call("POST", "/v1/payouts", form={
            "amount": str(proposal["amount_cents"]), "currency": "usd",
            "destination": proposal["destination"],
            "metadata[proposal_id]": proposal["id"],
        }, extra={"Idempotency-Key": proposal["idempotency_key"]})
        if (status in (200, 201) and isinstance(data, dict)
                and isinstance(data.get("id"), str) and data["id"]):
            return data["id"]
        if status >= 500 or status in (408, 409, 425, 429):
            raise AmbiguousOutcome(f"stripe create http={status}; outcome uncertain")
        raise DefiniteReject(f"stripe create rejected http={status}")

    def get_status(self, proposal) -> ProviderStatus:
        ref = proposal["provider_ref"]
        if not ref:
            raise AmbiguousOutcome("no provider_ref recorded; manual reconciliation required")
        status, data = self._call("GET", f"/v1/payouts/{urllib.parse.quote(ref, safe='')}")
        if status != 200 or not isinstance(data, dict):
            raise AmbiguousOutcome(f"stripe read-back http={status}")
        raw_status = data.get("status", "")
        st = {"paid": "VERIFIED", "failed": "FAILED", "canceled": "FAILED"}.get(
            raw_status, "PENDING")
        amount = data.get("amount")
        dest = data.get("destination", "")
        return ProviderStatus(
            st, amount if _is_int(amount) else -1,
            str(data.get("currency", "")).upper(),
            dest if isinstance(dest, str) else "",
            raw_status if isinstance(raw_status, str) else "",
            provider_ref=data["id"] if isinstance(data.get("id"), str) and data["id"] else ref)

    def verify_webhook(self, headers: dict, body: bytes) -> dict:
        secret = self.cfg.stripe_webhook_secret
        if is_placeholder(secret):
            raise Forbidden("stripe webhook secret not configured")
        lowered = {str(k).lower(): v for k, v in headers.items()}
        sig_header = lowered.get("stripe-signature") or ""
        if not isinstance(sig_header, str):
            raise Forbidden("stripe webhook signature missing")
        parts = dict(p.split("=", 1) for p in sig_header.split(",") if "=" in p)
        ts, sig = parts.get("t", ""), parts.get("v1", "")
        try:
            ts_int = int(ts)
        except ValueError:
            raise Forbidden("stripe webhook timestamp invalid")
        if not ts or not sig or abs(time.time() - ts_int) > 300:
            raise Forbidden("stripe webhook timestamp/signature missing or stale")
        expected = hmac.new(secret.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig):
            raise Forbidden("stripe webhook signature invalid")
        try:
            event = json.loads(body.decode())
        except (ValueError, UnicodeDecodeError) as e:
            raise Forbidden("stripe webhook body is not JSON") from e
        if not isinstance(event, dict):
            raise Forbidden("stripe webhook event is not an object")
        return event


class MockProvider:
    """Self-test only. Never selectable via env/CLI; results are not settlement."""
    rail = "mock"

    def __init__(self):
        self.records = {}
        self.create_calls = 0

    def verify_readonly(self, proposal, store):
        return [{"name": "mock_provider", "status": "pass",
                 "detail": "MOCK evidence for self-test only, not real settlement"}]

    def create_payout(self, proposal):
        self.create_calls += 1
        dest = proposal["destination"]
        if dest.startswith("crash@"):
            raise RuntimeError("mock unexpected provider crash")
        if dest.startswith("emptyref@"):
            return ""
        if dest.startswith("fail@"):
            raise DefiniteReject("mock definite rejection")
        ref = "mock_" + uuid.uuid4().hex[:12]
        status = "VERIFIED"
        amount = proposal["amount_cents"]
        if dest.startswith("pending@"):
            status = "PENDING"
        if dest.startswith("mismatch@"):
            amount += 1
        self.records[ref] = ProviderStatus(status, amount, "USD", dest, "mock",
                                           provider_ref=ref)
        if dest.startswith("ambig@"):
            # Provider accepted but the response was lost; ref is recoverable
            # in the mock by proposal id to exercise reconcile.
            self.records["by_proposal:" + proposal["id"]] = self.records[ref]
            raise AmbiguousOutcome("mock lost response after accept")
        return ref

    def get_status(self, proposal):
        ref = proposal["provider_ref"] or ("by_proposal:" + proposal["id"])
        st = self.records.get(ref)
        if st is None:
            raise AmbiguousOutcome("mock ref not found")
        if st.status == "PENDING":
            st = ProviderStatus("VERIFIED", st.amount_cents, st.currency, st.destination,
                                "mock", provider_ref=st.provider_ref)
            self.records[ref] = st
        return st

    def verify_webhook(self, headers, body):
        return json.loads(body.decode())


def prior_settled(store: Store, rail: str, destination: str) -> bool:
    conn = store.connect()
    try:
        row = conn.execute(
            "SELECT 1 FROM proposals WHERE rail=? AND destination=? AND status='SETTLED' LIMIT 1",
            (rail, destination)).fetchone()
        return row is not None
    finally:
        conn.close()


def recovery_decide(proposal, ps) -> str:
    """Corrected table: mismatch/unknown escalate; never auto-reverse."""
    if ps is None:
        return "ESCALATE"
    match = (ps.amount_cents == proposal["amount_cents"]
             and ps.currency.upper() == proposal["currency"].upper()
             and (not ps.destination
                  or ps.destination.lower() == proposal["destination"].lower()))
    if ps.status == "VERIFIED":
        return "SETTLE" if match else "ESCALATE"
    if ps.status == "RETURNED":
        return "RETURN" if match else "ESCALATE"
    if ps.status == "FAILED":
        return "RELEASE" if match else "ESCALATE"
    if ps.status == "PENDING":
        return "RETRY_VERIFY" if match else "ESCALATE"
    return "ESCALATE"


# ---------------------------------------------------------------------------
# Core system
# ---------------------------------------------------------------------------

class System:
    def __init__(self, cfg: Config, providers: dict = None, allow_mock: bool = False):
        self.cfg = cfg
        self.store = Store(cfg.db_path)
        self.intents = IntentLedgerStore(self.store)
        self.allow_mock = allow_mock
        self.providers = providers or {
            "paypal": PayPalProvider(cfg),
            "stripe": StripeProvider(cfg),
        }
        if not isinstance(self.providers, dict) or not self.providers:
            raise AbsError("providers must be a non-empty dict")
        self._backfill_intents()

    def _backfill_intents(self):
        """Migration: pre-wiring PROPOSED/APPROVED proposals get an intent
        envelope bound to their exact fields. Dispatched/terminal legacy
        proposals are left alone (their journals close via the legacy path)."""
        with self.store.tx() as conn:
            rows = conn.execute(
                "SELECT p.* FROM proposals p LEFT JOIN payment_intents i"
                " ON i.intent_id=p.id WHERE i.intent_id IS NULL"
                " AND p.status IN ('PROPOSED','APPROVED')").fetchall()
            for row in rows:
                if row["rail"] not in INTENT_RAIL_BY_PROPOSAL_RAIL:
                    continue
                payload = make_payout_intent_payload(
                    row["id"], row["rail"], row["destination"],
                    row["amount_cents"], row["currency"])
                self.intents.insert_intent_in_tx(conn, row["id"], payload)
                audit(conn, "INTENT_BACKFILLED", row["id"], {"rail": row["rail"]})

    # -- cleared funding ------------------------------------------------------
    def credit_cleared_funding(self, amount_cents: int, evidence_ref: str,
                               source: str = "") -> dict:
        """Credit cleared funds against a unique evidence reference.

        Owner-attested funding record (audit + journal + idempotent ref).
        This does not prove provider balance; Step 1 checks that separately
        and READY requires both. No provider money moves here.
        """
        if not _is_int(amount_cents) or amount_cents <= 0:
            raise AbsError("amount_cents must be a positive integer")
        if amount_cents > HARD_MAX_PER_DAY_CENTS:
            raise Forbidden(f"single funding credit capped at {HARD_MAX_PER_DAY_CENTS}c")
        if (not evidence_ref or not isinstance(evidence_ref, str)
                or len(evidence_ref) > 128
                or any(ord(c) < 33 or ord(c) == 127 for c in evidence_ref)):
            raise AbsError("evidence_ref required (unique funding evidence id,"
                           " <=128 chars, no whitespace/control)")
        if not isinstance(source, str) or len(source) > 128:
            raise AbsError("source must be a short label (<=128 chars, never a secret)")
        with self.store.tx() as conn:
            existing = conn.execute(
                "SELECT * FROM cleared_funding WHERE evidence_ref=?",
                (evidence_ref,)).fetchone()
            if existing:
                if existing["amount_minor"] != amount_cents:
                    raise Conflict("evidence_ref already used for a different amount")
                return {"evidence_ref": evidence_ref, "amount_cents": amount_cents,
                        "duplicate": True,
                        "cleared_balance_cents": self.intents.cleared_balance_in_tx(conn),
                        "money_moved_cents": 0}
            conn.execute(
                "INSERT INTO cleared_funding(evidence_ref,account_id,amount_minor,source,created_at)"
                " VALUES(?,?,?,?,?)",
                (evidence_ref, CLEARED_ACCOUNT_ID, amount_cents, source, iso(utcnow())))
            conn.execute(
                "INSERT OR IGNORE INTO cleared_balances(account_id,cleared_balance_minor)"
                " VALUES(?,0)", (CLEARED_ACCOUNT_ID,))
            conn.execute(
                "UPDATE cleared_balances SET cleared_balance_minor=cleared_balance_minor+?"
                " WHERE account_id=?", (amount_cents, CLEARED_ACCOUNT_ID))
            post_journal(conn, f"funding:{evidence_ref}", "funding", [
                ("1020:CLEARED_FUNDS", amount_cents, 0),
                ("3000:FUNDING_SOURCE", 0, amount_cents),
            ])
            audit(conn, "CLEARED_FUNDING_CREDITED", evidence_ref,
                  {"amount_cents": amount_cents, "source": source})
            balance = self.intents.cleared_balance_in_tx(conn)
        return {"evidence_ref": evidence_ref, "amount_cents": amount_cents,
                "duplicate": False, "cleared_balance_cents": balance,
                "money_moved_cents": 0,
                "note": "owner-attested funding evidence recorded; provider "
                        "balance is still checked separately in Step 1"}

    def renew_intent(self, proposal_id: str) -> dict:
        """Extend an expired, unconsumed intent envelope (pre-dispatch only).

        Renewal never approves or dispatches: fresh Step 1 READY and a fresh
        exact approval are still required afterwards. Payload binding must
        still match the proposal exactly or renewal is refused.
        """
        with self.store.tx() as conn:
            proposal = conn.execute(
                "SELECT * FROM proposals WHERE id=?", (proposal_id,)).fetchone()
            if not proposal:
                raise NotFound("proposal not found")
            if proposal["status"] not in ("PROPOSED", "APPROVED"):
                raise Conflict(f"cannot renew intent in status {proposal['status']}")
            row = conn.execute(
                "SELECT * FROM payment_intents WHERE intent_id=?",
                (proposal_id,)).fetchone()
            if not row or row["status"] != "ACTIVE" or row["consumed_at"]:
                raise Conflict("intent missing, consumed, or not ACTIVE; "
                               "create a new proposal")
            try:
                payload = json.loads(row["payload_json"])
                intent = payload["payment_intent"]
                constraints = intent["constraints"]
            except (json.JSONDecodeError, TypeError, KeyError):
                raise Conflict("corrupt intent payload; create a new proposal")
            if (intent.get("intent_id") != proposal_id
                    or intent.get("rail") != INTENT_RAIL_BY_PROPOSAL_RAIL.get(proposal["rail"])
                    or constraints.get("recipient_id") != proposal["destination"]
                    or constraints.get("max_amount_minor") != proposal["amount_cents"]
                    or constraints.get("currency") != proposal["currency"]
                    or constraints.get("single_use") is not True):
                raise Conflict("intent binding does not match proposal; "
                               "refusing renewal, create a new proposal")
            new_expiry = iso(utcnow() + timedelta(seconds=INTENT_TTL_SECONDS))
            intent["expires_at"] = new_expiry
            conn.execute(
                "UPDATE payment_intents SET payload_json=? WHERE intent_id=?"
                " AND status='ACTIVE' AND consumed_at IS NULL",
                (json.dumps(payload), proposal_id))
            audit(conn, "INTENT_RENEWED", proposal_id, {"expires_at": new_expiry})
        return {"proposal_id": proposal_id, "intent_expires_at": new_expiry,
                "money_moved_cents": 0,
                "note": "envelope renewed only; fresh verify + exact approval "
                        "still required"}

    # -- helpers ------------------------------------------------------------
    def get_proposal(self, proposal_id: str) -> dict:
        if not isinstance(proposal_id, str) or not proposal_id:
            raise NotFound("proposal not found")
        conn = self.store.connect()
        try:
            row = conn.execute("SELECT * FROM proposals WHERE id=?", (proposal_id,)).fetchone()
            if not row:
                raise NotFound("proposal not found")
            return dict(row)
        finally:
            conn.close()

    def _transition(self, conn, proposal, new_status, reason="", provider_ref=None):
        cur = conn.execute(
            "UPDATE proposals SET status=?, last_reason=?, version=version+1, updated_at=?,"
            " provider_ref=COALESCE(?,provider_ref) WHERE id=? AND version=? AND status=?",
            (new_status, reason, iso(utcnow()), provider_ref,
             proposal["id"], proposal["version"], proposal["status"]))
        if cur.rowcount != 1:
            raise Conflict(f"state changed concurrently for {proposal['id']}")
        audit(conn, "PROPOSAL_" + new_status, proposal["id"], {"reason": reason})

    # -- propose ------------------------------------------------------------
    def propose(self, rail, destination, amount_cents, idempotency_key, currency="USD"):
        if not all(isinstance(x, str) for x in (rail, destination, idempotency_key, currency)):
            raise AbsError("rail, destination, idempotency_key, currency must be strings")
        rail = rail.strip().lower()
        destination = destination.strip()
        currency = currency.strip().upper()
        if rail == "mock" and not self.allow_mock:
            raise Forbidden("mock rail exists only inside the self-test")
        if rail not in self.providers:
            raise AbsError(f"unknown rail {rail}")
        if currency != "USD":
            raise AbsError("USD only")
        if not _is_int(amount_cents) or amount_cents <= 0:
            raise AbsError("amount_cents must be a positive integer")
        if amount_cents > self.cfg.max_per_payout:
            raise Forbidden(f"amount exceeds per-payout cap {self.cfg.max_per_payout}c")
        if not destination or not idempotency_key:
            raise AbsError("destination and idempotency_key required")
        if len(destination) > 254 or len(idempotency_key) > 100:
            raise AbsError("destination/idempotency_key too long")
        if any(ord(c) < 33 or ord(c) == 127 for c in destination + idempotency_key):
            raise AbsError("destination/idempotency_key must not contain"
                           " whitespace or control characters")
        if rail == "paypal" and ("@" not in destination
                                  or destination.startswith("@")
                                  or destination.endswith("@")):
            raise AbsError("paypal destination must be an email address")
        if rail != "mock" and not self.cfg.destination_allowed(rail, destination):
            raise Forbidden("destination not on allowlist")
        intent = {"rail": rail, "destination": destination,
                  "amount_cents": amount_cents, "currency": currency}
        intent_hash = sha256_hex(canonical(intent))
        proposal_id = "prop_" + uuid.uuid4().hex[:16]
        with self.store.tx() as conn:
            existing = conn.execute(
                "SELECT * FROM proposals WHERE idempotency_key=?", (idempotency_key,)).fetchone()
            if existing:
                if existing["intent_hash"] != intent_hash:
                    raise Conflict("idempotency key already used for a different intent")
                if existing["status"] in ("PROPOSED", "APPROVED") and not conn.execute(
                        "SELECT 1 FROM payment_intents WHERE intent_id=?",
                        (existing["id"],)).fetchone():
                    self.intents.insert_intent_in_tx(
                        conn, existing["id"],
                        make_payout_intent_payload(existing["id"], rail, destination,
                                                   amount_cents, currency))
                return dict(existing)
            now = iso(utcnow())
            conn.execute(
                "INSERT INTO proposals(id,idempotency_key,intent_hash,rail,destination,"
                "amount_cents,currency,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,'PROPOSED',?,?)",
                (proposal_id, idempotency_key, intent_hash, rail, destination,
                 amount_cents, currency, now, now))
            self.intents.insert_intent_in_tx(
                conn, proposal_id,
                make_payout_intent_payload(proposal_id, rail, destination,
                                           amount_cents, currency))
            audit(conn, "PROPOSAL_CREATED", proposal_id, intent)
        return self.get_proposal(proposal_id)

    # -- Step 1: verify, no money ------------------------------------------
    def verify(self, proposal_id: str) -> dict:
        proposal = self.get_proposal(proposal_id)
        if proposal["status"] not in ("PROPOSED", "APPROVED"):
            raise Conflict(f"cannot verify proposal in status {proposal['status']};"
                           " use reconcile for dispatched proposals")
        checks = []
        def add(name, status, detail):
            checks.append({"name": name, "status": status, "detail": detail})
        add("amount_within_cap",
            "pass" if proposal["amount_cents"] <= self.cfg.max_per_payout else "fail",
            f"{proposal['amount_cents']}c <= {self.cfg.max_per_payout}c")
        add("destination_allowlisted",
            "pass" if proposal["rail"] == "mock"
            or self.cfg.destination_allowed(proposal["rail"], proposal["destination"]) else "fail",
            proposal["destination"])
        add("live_gates", "pass" if self.cfg.live_gates_open() or proposal["rail"] == "mock" else "fail",
            "ABS_LIVE_ENABLED + ABS_I_UNDERSTAND_REAL_MONEY_MOVES")
        add("owner_token_configured",
            "pass" if not is_placeholder(self.cfg.owner_token)
            and len(self.cfg.owner_token) >= 16 else "fail",
            "ABS_OWNER_TOKEN (min 16 chars)")
        # Intent envelope + cleared funds (Step 1 reads only; consumption,
        # reservation and approval are enforced atomically at dispatch).
        intent_row = self.intents.get_intent(proposal_id)
        if intent_row is None:
            add("payment_intent_active", "fail", "no intent row for proposal")
        elif intent_row["status"] != "ACTIVE" or intent_row["consumed_at"]:
            add("payment_intent_active", "fail",
                f"intent status={intent_row['status']} consumed={bool(intent_row['consumed_at'])}")
        else:
            try:
                payload = json.loads(intent_row["payload_json"])
                env = validate_payment_intent(
                    payload, proposed_amount_minor=proposal["amount_cents"],
                    proposed_currency=proposal["currency"],
                    proposed_recipient_id=proposal["destination"],
                    expected_intent_id=proposal_id,
                    abs_v2_cleared_balance_minor=self.intents.cleared_balance(),
                    reservation_active=True, human_approval_present=True)
                # Reservation/approval are Step 2 records, checked at dispatch;
                # here only the envelope itself must be sound.
                env_reasons = [r for r in env.reasons if r not in (
                    "missing_active_abs_v2_reservation",
                    "missing_specific_human_approval",
                    "insufficient_cleared_balance",
                    "missing_abs_v2_cleared_balance")]
                add("payment_intent_active", "pass" if not env_reasons else "fail",
                    "envelope bound to exact recipient/amount/rail"
                    if not env_reasons else ",".join(env_reasons))
            except (json.JSONDecodeError, TypeError):
                add("payment_intent_active", "fail", "corrupt_intent_payload")
        cleared = self.intents.cleared_balance()
        add("cleared_balance_covers",
            "pass" if cleared is not None and cleared >= proposal["amount_cents"] else "fail",
            f"cleared {cleared}c, need {proposal['amount_cents']}c; "
            "credit funding with evidence ref if short")
        provider = self.providers[proposal["rail"]]
        try:
            provider_checks = provider.verify_readonly(proposal, self.store)
            if not isinstance(provider_checks, list) or not all(
                    isinstance(c, dict) and isinstance(c.get("name"), str)
                    and c.get("status") in ("pass", "fail", "manual")
                    for c in provider_checks):
                raise AbsError("provider returned malformed checks")
            checks.extend(provider_checks)
        except Exception as e:  # provider read must never crash Step 1
            add("provider_verify_readonly", "fail",
                f"{type(e).__name__}: {str(e)[:160]}")
        counts = {s: sum(1 for c in checks if c["status"] == s) for s in ("pass", "fail", "manual")}
        ready = counts["fail"] == 0 and counts["manual"] == 0
        decision = "READY_TO_REQUEST_APPROVAL" if ready else "STOP_DO_NOT_SEND"
        report_id = "rep_" + uuid.uuid4().hex[:16]
        now = utcnow()
        with self.store.tx() as conn:
            conn.execute(
                "INSERT INTO verify_reports(id,proposal_id,rail,decision,checks_json,created_at,expires_at)"
                " VALUES(?,?,?,?,?,?,?)",
                (report_id, proposal_id, proposal["rail"], decision, canonical(checks),
                 iso(now), iso(datetime.fromtimestamp(now.timestamp() + REPORT_TTL_SECONDS, timezone.utc))))
            audit(conn, "STEP1_" + decision, proposal_id, {"report_id": report_id, "counts": counts})
        return {"report_id": report_id, "proposal_id": proposal_id, "decision": decision,
                "counts": counts, "checks": checks,
                "live_payouts_disabled": not self.cfg.live_gates_open(),
                "eligible_to_request_approval": ready,
                "money_moved_cents": 0}

    def _fresh_ready_report(self, conn, proposal_id):
        row = conn.execute(
            "SELECT * FROM verify_reports WHERE proposal_id=? ORDER BY created_at DESC LIMIT 1",
            (proposal_id,)).fetchone()
        if not row or row["decision"] != "READY_TO_REQUEST_APPROVAL":
            raise Forbidden("no READY Step 1 report; approval cannot be requested")
        if parse_iso(row["expires_at"]) < utcnow():
            raise Forbidden("Step 1 report expired; re-run verification")
        return row

    # -- Step 2a: exact approval (does not dispatch) ------------------------
    def approve(self, proposal_id: str, phrase: str) -> dict:
        if not isinstance(phrase, str):
            raise Forbidden("approval phrase must be a string")
        proposal = self.get_proposal(proposal_id)
        expected = (f"SEND {money_str(proposal['amount_cents'])} USD TO {proposal['destination']}"
                    f" VIA {proposal['rail']} FOR {proposal['id']}")
        if not hmac.compare_digest(phrase.strip(), expected):
            raise Forbidden(f"approval phrase must match exactly: {expected}")
        with self.store.tx() as conn:
            fresh = conn.execute("SELECT * FROM proposals WHERE id=?", (proposal_id,)).fetchone()
            if fresh["status"] == "APPROVED":
                # Re-approval only when the prior approval expired unconsumed;
                # a live approval can never be replaced or doubled.
                prior = conn.execute(
                    "SELECT * FROM approvals WHERE proposal_id=?", (proposal_id,)).fetchone()
                if prior and not prior["consumed_at"] and parse_iso(prior["expires_at"]) < utcnow():
                    conn.execute("DELETE FROM approvals WHERE id=?", (prior["id"],))
                    audit(conn, "APPROVAL_EXPIRED_REPLACED", proposal_id,
                          {"prior_approval_id": prior["id"]})
                else:
                    raise Conflict("proposal already APPROVED with a live approval")
            elif fresh["status"] != "PROPOSED":
                raise Conflict(f"proposal is {fresh['status']}, not PROPOSED")
            intent_row = conn.execute(
                "SELECT status,consumed_at,payload_json FROM payment_intents"
                " WHERE intent_id=?", (proposal_id,)).fetchone()
            if not intent_row or intent_row["status"] != "ACTIVE" or intent_row["consumed_at"]:
                raise Conflict("payment intent missing, consumed, or not ACTIVE; "
                               "create a new proposal")
            try:
                envelope = json.loads(intent_row["payload_json"])["payment_intent"]
                expires = _parse_iso_utc(envelope.get("expires_at"))
                constraints = envelope.get("constraints") or {}
            except (json.JSONDecodeError, TypeError, KeyError, AttributeError):
                raise Conflict("corrupt intent payload; create a new proposal")
            if expires is None or expires <= utcnow():
                raise Conflict("payment intent envelope expired; renew-intent"
                               " then re-verify before approval")
            if (constraints.get("recipient_id") != fresh["destination"]
                    or constraints.get("max_amount_minor") != fresh["amount_cents"]
                    or envelope.get("rail") != INTENT_RAIL_BY_PROPOSAL_RAIL.get(fresh["rail"])):
                raise Conflict("payment intent binding does not match proposal")
            report = self._fresh_ready_report(conn, proposal_id)
            nonce = secrets.token_hex(16)
            expires = datetime.fromtimestamp(utcnow().timestamp() + APPROVAL_TTL_SECONDS, timezone.utc)
            conn.execute(
                "INSERT INTO approvals(id,proposal_id,intent_hash,report_id,nonce,expires_at,created_at)"
                " VALUES(?,?,?,?,?,?,?)",
                ("app_" + uuid.uuid4().hex[:16], proposal_id, fresh["intent_hash"],
                 report["id"], nonce, iso(expires), iso(utcnow())))
            self._transition(conn, dict(fresh), "APPROVED", "exact owner approval recorded")
        return {"proposal_id": proposal_id, "status": "APPROVED",
                "expires_at": iso(expires), "money_moved_cents": 0,
                "note": "approval recorded; dispatch is a separate step"}

    # -- Step 2b: dispatch ---------------------------------------------------
    def dispatch(self, proposal_id: str) -> dict:
        proposal = self.get_proposal(proposal_id)
        if proposal["rail"] == "mock" and not self.allow_mock:
            raise Forbidden("mock provider cannot dispatch outside self-test")
        if proposal["rail"] != "mock" and not self.cfg.live_gates_open():
            raise Forbidden("live execution disabled; $0 moved")
        if proposal["rail"] != "mock" and not self.cfg.destination_allowed(
                proposal["rail"], proposal["destination"]):
            raise Forbidden("destination no longer on allowlist; dispatch refused")
        if proposal["amount_cents"] > self.cfg.max_per_payout:
            raise Forbidden("amount exceeds current per-payout cap; dispatch refused")
        if proposal["rail"] == "paypal" and self.cfg.paypal_env != "live":
            raise Forbidden("PAYPAL_ENV is not live; sandbox never settles real money")
        if proposal["rail"] == "stripe" and not str(
                self.cfg.stripe_secret_key).startswith("sk_live_"):
            raise Forbidden("Stripe live key required; test keys never settle real money")
        # Atomic: consume approval, debit daily cap, reserve ledger, mark
        # DISPATCHING — all before any provider call.
        with self.store.tx() as conn:
            fresh = dict(conn.execute(
                "SELECT * FROM proposals WHERE id=?", (proposal_id,)).fetchone())
            if fresh["status"] != "APPROVED":
                raise Conflict(f"proposal is {fresh['status']}, not APPROVED; dispatch refused")
            appr = conn.execute(
                "SELECT * FROM approvals WHERE proposal_id=?", (proposal_id,)).fetchone()
            if not appr or appr["consumed_at"] or parse_iso(appr["expires_at"]) < utcnow():
                raise Forbidden("approval missing, consumed, or expired")
            if appr["intent_hash"] != fresh["intent_hash"]:
                raise Forbidden("approval does not bind this intent")
            self._fresh_ready_report(conn, proposal_id)
            today = utcnow().date().isoformat()
            row = conn.execute(
                "SELECT COALESCE(SUM(amount_cents),0) AS s FROM proposals"
                " WHERE dispatched_at LIKE ? AND status IN ('DISPATCHING','PENDING','UNCERTAIN','ESCALATED','SETTLED','RETURNED')",
                (today + "%",)).fetchone()
            if int(row["s"]) + fresh["amount_cents"] > self.cfg.max_per_day:
                raise Forbidden(f"daily cap {self.cfg.max_per_day}c would be exceeded")
            post_journal(conn, proposal_id, "reserve", [
                ("1000:TREASURY_CLEARING", fresh["amount_cents"], 0),
                ("2100:PAYOUT_RESERVE", 0, fresh["amount_cents"]),
            ])
            # Intent gate, same transaction: reservation_active is true only
            # because the reserve journal was just posted above;
            # human_approval_present is true only because the exact approval
            # row was verified (phrase at approve time, intent_hash, expiry,
            # unconsumed) above. Any failure rolls back reserve + approval.
            consumed = self.intents.consume_in_tx(
                conn, proposal_id, approval_id=appr["id"],
                proposed_amount_minor=fresh["amount_cents"],
                proposed_currency=fresh["currency"],
                proposed_recipient_id=fresh["destination"],
                account_id=CLEARED_ACCOUNT_ID,
                reservation_active=True, human_approval_present=True)
            if not consumed.ok:
                raise Forbidden("payment intent gate refused dispatch: "
                                + ",".join(consumed.reasons))
            conn.execute("UPDATE approvals SET consumed_at=? WHERE id=?", (iso(utcnow()), appr["id"]))
            conn.execute("UPDATE proposals SET dispatched_at=? WHERE id=?",
                         (iso(utcnow()), proposal_id))
            self._transition(conn, fresh, "DISPATCHING", "intent+reserve durable before provider call")
            proposal = fresh
        provider = self.providers[proposal["rail"]]
        try:
            provider_ref = provider.create_payout(proposal)
            if (not isinstance(provider_ref, str) or not provider_ref.strip()
                    or len(provider_ref) > 255
                    or any(ord(c) < 33 or ord(c) == 127 for c in provider_ref)):
                raise AmbiguousOutcome("provider returned no usable reference;"
                                       " outcome uncertain")
        except DefiniteReject as e:
            try:
                self._apply_terminal(proposal_id, "FAILED", f"definite rejection: {e}")
            except Conflict:
                pass  # a webhook/read-back already reached a terminal state
            return self.get_proposal(proposal_id)
        except Exception as e:  # AmbiguousOutcome or anything unexpected
            with self.store.tx() as conn:
                fresh = dict(conn.execute(
                    "SELECT * FROM proposals WHERE id=?", (proposal_id,)).fetchone())
                if fresh["status"] == "DISPATCHING":
                    self._transition(conn, fresh, "UNCERTAIN",
                                     f"{type(e).__name__}: {e}; frozen for read-back"
                                     " reconcile, do not re-dispatch")
                    self._queue_verify_job(conn, proposal_id, delay=30)
            return self.get_proposal(proposal_id)
        with self.store.tx() as conn:
            fresh = dict(conn.execute(
                "SELECT * FROM proposals WHERE id=?", (proposal_id,)).fetchone())
            if fresh["status"] in TERMINAL:
                return fresh
            self._transition(conn, fresh, "PENDING", "provider accepted; awaiting verification",
                             provider_ref=provider_ref)
            self._queue_verify_job(conn, proposal_id)
        return self.get_proposal(proposal_id)

    @staticmethod
    def _queue_verify_job(conn, proposal_id: str, delay: float = 0) -> None:
        """Queue a verify job unless one is already queued/processing."""
        existing = conn.execute(
            "SELECT 1 FROM jobs WHERE proposal_id=? AND kind='verify'"
            " AND status IN ('QUEUED','PROCESSING') LIMIT 1",
            (proposal_id,)).fetchone()
        if not existing:
            conn.execute(
                "INSERT INTO jobs(proposal_id,kind,run_at) VALUES(?,'verify',?)",
                (proposal_id, time.time() + delay))

    # -- terminal application (exactly once) --------------------------------
    def _apply_terminal(self, proposal_id, new_status, reason, provider_ref=None):
        with self.store.tx() as conn:
            row = conn.execute(
                "SELECT * FROM proposals WHERE id=?", (proposal_id,)).fetchone()
            if row is None:
                raise NotFound("proposal not found")
            fresh = dict(row)
            if fresh["status"] == new_status:
                return fresh
            # RETURNED is the one transition allowed out of a terminal
            # state: SETTLED -> RETURNED reverses the settlement. Every
            # other terminal state is final; conflicts freeze.
            if fresh["status"] in TERMINAL and not (
                    fresh["status"] == "SETTLED" and new_status == "RETURNED"):
                raise Conflict(f"already {fresh['status']}; cannot become {new_status}")
            if fresh["status"] not in ("DISPATCHING", "PENDING", "UNCERTAIN",
                                       "ESCALATED", "SETTLED"):
                raise Conflict(
                    f"cannot apply {new_status} from {fresh['status']};"
                    " no reserve is held for an undispatched proposal")
            appr = conn.execute(
                "SELECT id FROM approvals WHERE proposal_id=?", (proposal_id,)).fetchone()
            approval_id = appr["id"] if appr else None
            effective_ref = provider_ref or fresh["provider_ref"]
            if new_status == "SETTLED":
                post_journal(conn, proposal_id, "settle", [
                    ("2100:PAYOUT_RESERVE", fresh["amount_cents"], 0),
                    ("1010:EXTERNAL_PAYOUT_CLEARED", 0, fresh["amount_cents"]),
                ])
                intent_result = self.intents.transition_in_tx(
                    conn, proposal_id, approval_id, action="settle",
                    provider_reference=effective_ref)
            elif new_status in ("FAILED", "REJECTED"):
                post_journal(conn, proposal_id, "release", [
                    ("2100:PAYOUT_RESERVE", fresh["amount_cents"], 0),
                    ("1000:TREASURY_CLEARING", 0, fresh["amount_cents"]),
                ])
                intent_result = self.intents.transition_in_tx(
                    conn, proposal_id, approval_id, action="release")
            elif new_status == "RETURNED" and fresh["status"] == "SETTLED":
                # Money came back after settlement: undo the external
                # clearing leg and re-credit cleared funds exactly once.
                post_journal(conn, proposal_id, "reverse", [
                    ("1000:TREASURY_CLEARING", fresh["amount_cents"], 0),
                    ("1010:EXTERNAL_PAYOUT_CLEARED", 0, fresh["amount_cents"]),
                ])
                intent_result = self.intents.transition_in_tx(
                    conn, proposal_id, approval_id, action="reverse")
            elif new_status == "RETURNED":
                # Returned before settlement was recorded: release reserve.
                post_journal(conn, proposal_id, "release", [
                    ("2100:PAYOUT_RESERVE", fresh["amount_cents"], 0),
                    ("1000:TREASURY_CLEARING", 0, fresh["amount_cents"]),
                ])
                intent_result = self.intents.transition_in_tx(
                    conn, proposal_id, approval_id, action="release")
            else:
                raise AbsError(f"unknown terminal status {new_status}")
            if not intent_result.ok:
                raise Conflict("intent transition refused terminal state: "
                               + ",".join(intent_result.reasons))
            self._transition(conn, fresh, new_status, reason,
                             provider_ref=effective_ref)
            return dict(conn.execute(
                "SELECT * FROM proposals WHERE id=?", (proposal_id,)).fetchone())

    def _escalate(self, proposal_id, reason):
        with self.store.tx() as conn:
            row = conn.execute(
                "SELECT * FROM proposals WHERE id=?", (proposal_id,)).fetchone()
            if row is None:
                raise NotFound("proposal not found")
            fresh = dict(row)
            if fresh["status"] in TERMINAL or fresh["status"] == "ESCALATED":
                return fresh
            if fresh["status"] not in ("DISPATCHING", "PENDING", "UNCERTAIN"):
                return fresh
            self._transition(conn, fresh, "ESCALATED", reason)
            return dict(conn.execute(
                "SELECT * FROM proposals WHERE id=?", (proposal_id,)).fetchone())

    # -- reconcile by provider read-back ------------------------------------
    def reconcile(self, proposal_id: str) -> dict:
        proposal = self.get_proposal(proposal_id)
        if proposal["status"] in TERMINAL and proposal["status"] != "SETTLED":
            return proposal
        if proposal["status"] not in ("PENDING", "UNCERTAIN", "DISPATCHING",
                                      "ESCALATED", "SETTLED"):
            raise Conflict(f"nothing to reconcile in status {proposal['status']}")
        provider = self.providers[proposal["rail"]]
        try:
            ps = provider.get_status(proposal)
        except Exception as e:  # AmbiguousOutcome or provider crash: freeze
            if proposal["status"] == "SETTLED":
                raise Conflict(f"settled read-back unavailable; frozen: {e}") from e
            return self._escalate(
                proposal_id, f"read-back unavailable: {type(e).__name__}: {e}")
        if (not isinstance(ps, ProviderStatus)
                or ps.status not in ("VERIFIED", "FAILED", "RETURNED",
                                     "PENDING", "UNKNOWN")
                or not _is_int(ps.amount_cents)
                or not isinstance(ps.currency, str)
                or not isinstance(ps.destination, str)):
            if proposal["status"] == "SETTLED":
                raise Conflict("settled read-back malformed; frozen")
            return self._escalate(proposal_id,
                                  "provider read-back malformed; frozen")
        action = recovery_decide(proposal, ps)
        if proposal["status"] == "SETTLED":
            # Only a provider-confirmed return may move a settled payout;
            # anything else that disagrees freezes without losing SETTLED.
            if action == "RETURN":
                return self._apply_terminal(
                    proposal_id, "RETURNED", f"provider returned: {ps.reason}",
                    provider_ref=ps.provider_ref or None)
            if action == "SETTLE":
                return proposal
            raise Conflict(
                f"settled proposal read-back {ps.status} ({ps.reason}) does not"
                " confirm settlement or return; frozen for manual reconciliation")
        if action == "SETTLE":
            return self._apply_terminal(proposal_id, "SETTLED", f"provider verified: {ps.reason}",
                                        provider_ref=ps.provider_ref or None)
        if action == "RETURN":
            return self._apply_terminal(proposal_id, "RETURNED", f"provider returned: {ps.reason}",
                                        provider_ref=ps.provider_ref or None)
        if action == "RELEASE":
            return self._apply_terminal(proposal_id, "FAILED", f"provider terminal: {ps.reason}",
                                        provider_ref=ps.provider_ref or None)
        if action == "RETRY_VERIFY":
            with self.store.tx() as conn:
                self._queue_verify_job(conn, proposal_id, delay=30)
            return self.get_proposal(proposal_id)
        return self._escalate(
            proposal_id,
            f"provider status {ps.status} amount={ps.amount_cents} dest={ps.destination} "
            f"does not match intent; frozen, no auto-reverse")

    # -- durable jobs with lease fencing ------------------------------------
    def claim_job(self, worker_id: str, lease_seconds=60):
        token = secrets.token_hex(16)
        now = time.time()
        with self.store.tx() as conn:
            row = conn.execute(
                "SELECT * FROM jobs WHERE (status='QUEUED' AND run_at<=?)"
                " OR (status='PROCESSING' AND locked_at<?) ORDER BY run_at,id LIMIT 1",
                (now, now - lease_seconds)).fetchone()
            if not row:
                return None
            if row["attempts"] >= row["max_attempts"]:
                conn.execute("UPDATE jobs SET status='DEAD_LETTER',last_error='max attempts'"
                             " WHERE id=?", (row["id"],))
                return {"dead_letter_proposal": row["proposal_id"]}
            conn.execute(
                "UPDATE jobs SET status='PROCESSING',locked_by=?,lease_token=?,locked_at=?,"
                "attempts=attempts+1 WHERE id=?",
                (worker_id, token, now, row["id"]))
            job = dict(row)
            job.update(status="PROCESSING", locked_by=worker_id, lease_token=token,
                       attempts=row["attempts"] + 1)
            return job

    def _finish_job(self, job, status, delay=0, error=""):
        with self.store.tx() as conn:
            cur = conn.execute(
                "UPDATE jobs SET status=?,run_at=?,locked_by=NULL,lease_token=NULL,last_error=?"
                " WHERE id=? AND lease_token=? AND status='PROCESSING'",
                (status, time.time() + delay, error, job["id"], job["lease_token"]))
            return cur.rowcount == 1

    def run_one_job(self, worker_id="worker-1") -> bool:
        job = self.claim_job(worker_id)
        if not job:
            return False
        if "dead_letter_proposal" in job:
            self._escalate(job["dead_letter_proposal"], "verification job exhausted; manual review")
            return True
        try:
            proposal = self.get_proposal(job["proposal_id"])
        except NotFound:
            self._finish_job(job, "COMPLETED", error="proposal missing")
            return True
        if proposal["status"] in TERMINAL and proposal["status"] != "SETTLED":
            self._finish_job(job, "COMPLETED")
            return True
        try:
            result = self.reconcile(job["proposal_id"])
        except AbsError as e:
            self._finish_job(job, "COMPLETED", error=f"reconcile refused: {e}")
            return True
        except Exception as e:  # never strand a claimed job on a crash
            if job["attempts"] >= 8:
                self._finish_job(job, "DEAD_LETTER",
                                 error=f"{type(e).__name__}: {str(e)[:200]}")
                self._escalate(job["proposal_id"],
                               "verification job crashed repeatedly; manual review")
            else:
                delay = min(300, 2 ** min(job["attempts"], 8))
                self._finish_job(job, "QUEUED", delay=delay,
                                 error=f"{type(e).__name__}: {str(e)[:200]}")
            return True
        if result["status"] in TERMINAL or result["status"] == "ESCALATED":
            self._finish_job(job, "COMPLETED")
        else:
            delay = min(300, 2 ** min(job["attempts"], 8))
            self._finish_job(job, "QUEUED", delay=delay, error="non-terminal provider status")
        return True

    # -- webhooks (corrected core wired in) -----------------------------------
    # Semantics: verified raw event is stored durably first (inbox RECEIVED);
    # apply + processed-marking commit together; not-yet-resolvable events
    # stay RECEIVED and raise RetryableWebhook (503) for provider redelivery
    # and redrive_webhooks(). sender_item_id is authoritative — an item event
    # whose sender_item_id does not resolve NEVER falls back to the batch.
    # Batch events resolve by batch_header.payout_batch_id (ABS batches are
    # single-item, so one proposal per provider_ref). A webhook never
    # finalizes by itself: it queues/triggers provider read-back reconcile,
    # which is also how RETURNED-after-SETTLED reverses exactly once.
    def handle_webhook(self, rail: str, headers: dict, body: bytes) -> dict:
        if not isinstance(rail, str) or rail not in self.providers:
            raise AbsError(f"unknown webhook rail {rail!r}")
        if rail == "mock" and not self.allow_mock:
            raise Forbidden("mock webhook exists only inside the self-test")
        if not isinstance(body, (bytes, bytearray)):
            raise AbsError("webhook body must be bytes")
        provider = self.providers[rail]
        event = provider.verify_webhook(headers, body)
        return self._ingest_webhook(rail, event, body)

    def _webhook_fields(self, rail: str, event: dict):
        """(event_id, event_type, proposal_id, provider_ref, resource, item)"""
        if not isinstance(event, dict):
            raise AbsError("webhook event is not an object")
        if rail == "paypal":
            resource = event.get("resource") or {}
            if not isinstance(resource, dict):
                raise AbsError("webhook resource is not an object")
            item = resource.get("payout_item") or {}
            if not isinstance(item, dict):
                raise AbsError("webhook payout_item is not an object")
            batch_ref = (resource.get("payout_batch_id")
                         or (resource.get("batch_header") or {}).get("payout_batch_id"))
            return (event.get("id"), event.get("event_type", ""),
                    item.get("sender_item_id"), batch_ref, resource, item)
        if rail == "stripe":
            data = event.get("data")
            obj = data.get("object") if isinstance(data, dict) else None
            if not isinstance(obj, dict):
                obj = {}
            metadata = obj.get("metadata")
            if not isinstance(metadata, dict):
                metadata = {}
            return (event.get("id"), event.get("type", ""),
                    metadata.get("proposal_id"),
                    obj.get("id"), obj, {})
        return (event.get("id"), event.get("type", ""),
                event.get("proposal_id"), event.get("provider_ref"), event, {})

    def _ingest_webhook(self, rail: str, event: dict, body: bytes) -> dict:
        (event_id, event_type, proposal_id,
         provider_ref, resource, item) = self._webhook_fields(rail, event)
        if not isinstance(event_id, str) or not event_id:
            raise AbsError("webhook missing event id")
        if not isinstance(event_type, str):
            raise AbsError("webhook event_type is not a string")
        # Durable inbox first (own transaction): only verified events reach
        # here, so redrive may trust the stored payload without re-verifying.
        with self.store.tx() as conn:
            existing = conn.execute(
                "SELECT status FROM webhook_inbox WHERE provider=? AND event_id=?",
                (rail, event_id)).fetchone()
            if existing and existing["status"] == "PROCESSED":
                return {"status": "duplicate_ignored", "event_id": event_id}
            if existing and existing["status"] == "DEAD":
                return {"status": "conflict_frozen", "event_id": event_id}
            if not existing:
                conn.execute(
                    "INSERT INTO webhook_inbox(provider,event_id,event_type,"
                    "payload_hash,status,created_at,raw_json,attempts)"
                    " VALUES(?,?,?,?,'RECEIVED',?,?,0)",
                    (rail, event_id, event_type,
                     sha256_hex(body.decode("utf-8", "replace")), iso(utcnow()),
                     json.dumps(event)))
        try:
            return self._apply_webhook(rail, event_id, event_type, proposal_id,
                                       provider_ref, resource, item)
        except RetryableWebhook as e:
            # Apply tx rolled back; record the attempt on the durable row.
            with self.store.tx() as conn:
                self._inbox_set(conn, rail, event_id, "RECEIVED", str(e)[:500])
            raise

    def _inbox_set(self, conn, rail, event_id, status, error=""):
        conn.execute(
            "UPDATE webhook_inbox SET status=?, error=?, attempts=attempts+1"
            " WHERE provider=? AND event_id=?", (status, error, rail, event_id))

    def _apply_webhook(self, rail, event_id, event_type, proposal_id,
                       provider_ref, resource, item) -> dict:
        # Unknown events ack; they must not 503-loop on resolution.
        if ((rail == "paypal" and event_type not in PAYPAL_KNOWN_EVENTS)
                or (rail == "stripe" and event_type not in STRIPE_PAYOUT_EVENTS)):
            with self.store.tx() as conn:
                self._inbox_set(conn, rail, event_id, "PROCESSED",
                                "unknown event type acknowledged")
            return {"status": "acknowledged", "event_type": event_type,
                    "event_id": event_id}
        is_batch = event_type.startswith("PAYMENT.PAYOUTSBATCH.")
        reconcile_id = None
        with self.store.tx() as conn:
            # --- resolution: authoritative id only, no guessing ---
            proposal = None
            if rail == "paypal" and not is_batch:
                if proposal_id is None:
                    self._inbox_set(conn, rail, event_id, "DEAD",
                                    "item event without sender_item_id")
                    audit(conn, "WEBHOOK_DEAD", event_id,
                          {"reason": "item event without sender_item_id"})
                    return {"status": "conflict_frozen", "event_id": event_id}
                if not isinstance(proposal_id, str):
                    self._inbox_set(conn, rail, event_id, "DEAD",
                                    "sender_item_id is not a string")
                    return {"status": "conflict_frozen", "event_id": event_id}
                row = conn.execute("SELECT * FROM proposals WHERE id=? AND rail='paypal'",
                                   (proposal_id,)).fetchone()
                proposal = dict(row) if row else None
            elif proposal_id:
                row = conn.execute("SELECT * FROM proposals WHERE id=?",
                                   (proposal_id,)).fetchone()
                proposal = dict(row) if row else None
            elif provider_ref:
                rows = conn.execute(
                    "SELECT * FROM proposals WHERE provider_ref=? AND rail=?",
                    (provider_ref, rail)).fetchall()
                if len(rows) > 1:
                    self._inbox_set(conn, rail, event_id, "DEAD",
                                    "provider_ref matches multiple proposals")
                    return {"status": "conflict_frozen", "event_id": event_id}
                proposal = dict(rows[0]) if rows else None
            if proposal is None:
                # May legitimately precede our dispatch record: keep the
                # verified payload pending and ask for redelivery.
                self._inbox_set(conn, rail, event_id, "RECEIVED",
                                "no matching proposal yet")
                raise RetryableWebhook(
                    f"webhook {event_id} ({event_type}) has no matching"
                    " proposal yet; retained pending for redelivery/redrive")
            # --- terms check (PayPal item events) ---
            if rail == "paypal" and not is_batch:
                mismatch = self._paypal_terms_mismatch(proposal, item)
                if mismatch:
                    if proposal["status"] in ("PENDING", "UNCERTAIN",
                                              "DISPATCHING", "ESCALATED"):
                        self._transition(conn, proposal, "ESCALATED",
                                         f"webhook terms mismatch: {mismatch};"
                                         " frozen, no auto-reverse")
                    self._inbox_set(conn, rail, event_id, "DEAD",
                                    f"terms mismatch: {mismatch}")
                    audit(conn, "WEBHOOK_TERMS_MISMATCH", proposal["id"],
                          {"event_type": event_type, "mismatch": mismatch})
                    return {"status": "conflict_frozen",
                            "proposal_id": proposal["id"], "event_id": event_id}
            # --- provider_ref binding ---
            if (provider_ref and proposal["provider_ref"]
                    and provider_ref != proposal["provider_ref"]):
                if proposal["status"] in ("PENDING", "UNCERTAIN",
                                          "DISPATCHING", "ESCALATED"):
                    self._transition(
                        conn, proposal, "ESCALATED",
                        f"webhook provider_ref {provider_ref} != stored"
                        f" {proposal['provider_ref']}; frozen, no auto-reverse")
                self._inbox_set(conn, rail, event_id, "DEAD",
                                "provider_ref mismatch")
                audit(conn, "WEBHOOK_REF_MISMATCH", proposal["id"],
                      {"provider": rail, "event_type": event_type})
                return {"status": "conflict_frozen",
                        "proposal_id": proposal["id"], "event_id": event_id}
            # --- status gate ---
            status = proposal["status"]
            if status in ("FAILED", "REJECTED", "RETURNED"):
                self._inbox_set(conn, rail, event_id, "PROCESSED",
                                f"proposal already {status}")
                return {"status": "ignored", "reason": "proposal_terminal",
                        "proposal_id": proposal["id"], "proposal_status": status}
            if status == "SETTLED" and event_type not in PAYPAL_RETURN_EVENTS:
                self._inbox_set(conn, rail, event_id, "PROCESSED",
                                "proposal already SETTLED")
                return {"status": "ignored", "reason": "proposal_settled",
                        "proposal_id": proposal["id"], "proposal_status": status}
            if status in ("PROPOSED", "APPROVED"):
                self._inbox_set(conn, rail, event_id, "PROCESSED",
                                "proposal not dispatched; nothing to reconcile")
                return {"status": "ignored", "reason": "proposal_not_dispatched",
                        "proposal_id": proposal["id"], "proposal_status": status}
            # Open dispatched (or SETTLED + return event): record ref, queue
            # verify job, mark processed — then read-back decides outside.
            if provider_ref and not proposal["provider_ref"]:
                conn.execute("UPDATE proposals SET provider_ref=? WHERE id=?",
                             (provider_ref, proposal["id"]))
            self._queue_verify_job(conn, proposal["id"])
            self._inbox_set(conn, rail, event_id, "PROCESSED")
            audit(conn, "WEBHOOK_RECEIVED", proposal["id"],
                  {"provider": rail, "event_type": event_type})
            reconcile_id = proposal["id"]
        try:
            result = self.reconcile(reconcile_id)
        except Conflict as e:
            with self.store.tx() as conn:
                self._inbox_set(conn, rail, event_id, "DEAD", str(e)[:500])
            return {"status": "conflict_frozen", "proposal_id": reconcile_id,
                    "event_id": event_id}
        return {"status": "processed", "proposal_id": reconcile_id,
                "proposal_status": result["status"], "event_id": event_id}

    @staticmethod
    def _paypal_terms_mismatch(proposal, item) -> str:
        amount = item.get("amount")
        if isinstance(amount, dict) and amount.get("value") is not None:
            try:
                cents = dollars_to_minor(str(amount["value"]))
            except ValueError:
                return f"unparseable amount {amount.get('value')!r}"
            if cents != proposal["amount_cents"]:
                return (f"amount {cents}c != proposal"
                        f" {proposal['amount_cents']}c")
            cur = amount.get("currency")
            if cur and str(cur).upper() != proposal["currency"].upper():
                return f"currency {cur} != {proposal['currency']}"
        receiver = item.get("receiver")
        if receiver and str(receiver).strip().lower() != proposal["destination"].strip().lower():
            return "receiver != proposal destination"
        return ""

    def redrive_webhooks(self, limit: int = 100) -> dict:
        """Reconciler tail: re-drive verified pending inbox events from the
        stored raw payload (no re-verification; rows are inserted only
        after signature verification). Safe to run repeatedly."""
        conn = self.store.connect()
        try:
            rows = conn.execute(
                "SELECT provider,event_id,raw_json FROM webhook_inbox"
                " WHERE status='RECEIVED' AND raw_json IS NOT NULL"
                " ORDER BY id LIMIT ?", (limit,)).fetchall()
        finally:
            conn.close()
        counts = {"processed": 0, "retry": 0, "conflict_frozen": 0,
                  "ignored": 0, "acknowledged": 0, "duplicate_ignored": 0}
        conn = self.store.connect()
        try:
            counts["legacy_no_payload"] = conn.execute(
                "SELECT COUNT(*) AS c FROM webhook_inbox"
                " WHERE status='RECEIVED' AND raw_json IS NULL").fetchone()["c"]
            counts["pending"] = conn.execute(
                "SELECT COUNT(*) AS c FROM webhook_inbox"
                " WHERE status='RECEIVED'").fetchone()["c"]
            counts["dead"] = conn.execute(
                "SELECT COUNT(*) AS c FROM webhook_inbox"
                " WHERE status='DEAD'").fetchone()["c"]
        finally:
            conn.close()
        for row in rows:
            try:
                event = json.loads(row["raw_json"])
                result = self._ingest_webhook(
                    row["provider"], event, row["raw_json"].encode())
                key = result.get("status", "retry")
            except RetryableWebhook:
                key = "retry"
            except Exception:
                key = "retry"
            counts[key if key in counts else "retry"] += 1
        return counts


# ---------------------------------------------------------------------------
# HTTP server (owner auth everywhere except health + signed webhooks)
# ---------------------------------------------------------------------------

def make_handler(system: System):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, status, obj):
            raw = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _body(self):
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                raise AbsError("invalid Content-Length")
            if length < 0 or length > 1 << 20:
                raise AbsError("body too large")
            return self.rfile.read(length) if length else b""

        @property
        def _path(self):
            return urllib.parse.urlparse(self.path).path

        def _owner(self):
            got = (self.headers.get("Authorization") or "").removeprefix("Bearer ")
            token = system.cfg.owner_token
            if (is_placeholder(token) or len(token) < 16
                    or not hmac.compare_digest(got.encode(), token.encode())):
                raise Forbidden("unauthorized")

        def do_GET(self):
            try:
                if self._path == "/health":
                    return self._send(200, {"status": "ok",
                                            "live_payouts_disabled": not system.cfg.live_gates_open()})
                self._owner()
                if self._path == "/v1/cleared-balance":
                    return self._send(200, {
                        "account_id": CLEARED_ACCOUNT_ID,
                        "cleared_balance_cents": system.intents.cleared_balance(),
                        "money_moved_cents": 0})
                if self._path.startswith("/v1/proposals/"):
                    return self._send(200, system.get_proposal(
                        urllib.parse.unquote(self._path.split("/")[3])))
                raise NotFound("not found")
            except AbsError as e:
                self._send(e.status, {"error": str(e)})
            except Exception as e:
                self._send(500, {"error": f"internal error: {type(e).__name__}"})

        def do_POST(self):
            try:
                body = self._body()
                if self._path in ("/webhooks/paypal", "/webhooks/stripe"):
                    rail = self._path.rsplit("/", 1)[1]
                    headers = {k.lower(): v for k, v in self.headers.items()}
                    return self._send(200, system.handle_webhook(rail, headers, body))
                self._owner()
                data = json.loads(body or b"{}")
                if not isinstance(data, dict):
                    raise AbsError("request body must be a JSON object")
                parts = [urllib.parse.unquote(p) for p in self._path.split("/") if p]
                if parts == ["v1", "webhooks", "redrive"]:
                    return self._send(200, system.redrive_webhooks())
                if parts == ["v1", "cleared-funding"]:
                    return self._send(201, system.credit_cleared_funding(
                        data["amount_cents"], data["evidence_ref"],
                        data.get("source", "")))
                if parts == ["v1", "proposals"]:
                    if not _is_int(data.get("amount_cents")):
                        raise AbsError("amount_cents must be an integer (no floats/bools)")
                    p = system.propose(data["rail"], data["destination"],
                                       data["amount_cents"], data["idempotency_key"],
                                       data.get("currency", "USD"))
                    return self._send(201, p)
                if len(parts) == 4 and parts[:2] == ["v1", "proposals"]:
                    pid, action = parts[2], parts[3]
                    if action == "verify":
                        return self._send(200, system.verify(pid))
                    if action == "approve":
                        return self._send(200, system.approve(pid, data.get("phrase", "")))
                    if action == "dispatch":
                        return self._send(200, system.dispatch(pid))
                    if action == "reconcile":
                        return self._send(200, system.reconcile(pid))
                    if action == "renew-intent":
                        return self._send(200, system.renew_intent(pid))
                raise NotFound("not found")
            except AbsError as e:
                self._send(e.status, {"error": str(e)})
            except (KeyError, ValueError, json.JSONDecodeError):
                self._send(400, {"error": "invalid request"})
            except Exception as e:
                self._send(500, {"error": f"internal error: {type(e).__name__}"})

    return Handler


def serve(system: System, addr: str):
    host, _, port = str(addr).rpartition(":")
    try:
        port_int = int(port)
    except ValueError:
        raise AbsError(f"invalid serve addr {addr!r}; expected host:port")
    if not (0 < port_int < 65536):
        raise AbsError(f"invalid serve port {port_int}")
    stop = threading.Event()

    def worker():
        last_redrive = 0.0
        while not stop.is_set():
            try:
                if time.time() - last_redrive > 60:
                    last_redrive = time.time()
                    system.redrive_webhooks()
                if not system.run_one_job("serve-worker"):
                    stop.wait(2)
            except Exception:
                stop.wait(2)

    threading.Thread(target=worker, daemon=True).start()
    server = ThreadingHTTPServer((host or "127.0.0.1", port_int), make_handler(system))
    server.daemon_threads = True
    print(f"ABS V2 listening on {addr}; live_payouts_disabled={not system.cfg.live_gates_open()}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        stop.set()


# ---------------------------------------------------------------------------
# Self-test (mock provider, $0 real, simulated results never called settled
# outside this test's internal state machine)
# ---------------------------------------------------------------------------

def self_test() -> int:
    import tempfile
    tmp = tempfile.mkdtemp(prefix="abs-v2-test-")
    cfg = Config(db_path=os.path.join(tmp, "test.db"), owner_token="test-owner-token-123456",
                 live_enabled=True, understand=True,
                 allowlist={"paypal": set(), "stripe": set()})
    mock = MockProvider()
    system = System(cfg, providers={"mock": mock}, allow_mock=True)
    passed = []

    def check(name, cond):
        passed.append((name, bool(cond)))
        print(f"{'PASS' if cond else 'FAIL'}  {name}")

    def flow(dest, cents, key):
        p = system.propose("mock", dest, cents, key)
        report = system.verify(p["id"])
        assert report["decision"] == "READY_TO_REQUEST_APPROVAL", report
        phrase = f"SEND {money_str(cents)} USD TO {dest} VIA mock FOR {p['id']}"
        system.approve(p["id"], phrase)
        return system.dispatch(p["id"])

    # intent wiring: unfunded cleared balance blocks READY (Step 1, $0)
    p_unfunded = system.propose("mock", "ok@example.com", 500, "k-unfunded")
    rep_unfunded = system.verify(p_unfunded["id"])
    check("unfunded cleared balance -> STOP_DO_NOT_SEND",
          rep_unfunded["decision"] == "STOP_DO_NOT_SEND" and any(
              c["name"] == "cleared_balance_covers" and c["status"] == "fail"
              for c in rep_unfunded["checks"]))
    check("proposal created its payment intent",
          system.intents.get_intent(p_unfunded["id"])["status"] == "ACTIVE")

    # cleared funding: evidence-ref idempotent, amount conflict refused
    f1 = system.credit_cleared_funding(10000, "mock-funding-1", "mock-self-test")
    f1dup = system.credit_cleared_funding(10000, "mock-funding-1", "mock-self-test")
    system.credit_cleared_funding(10000, "mock-funding-2", "mock-self-test")
    check("funding credit + duplicate evidence ignored",
          f1["cleared_balance_cents"] == 10000 and f1dup["duplicate"] is True
          and system.intents.cleared_balance() == 20000)
    try:
        system.credit_cleared_funding(9999, "mock-funding-1", "mock-self-test")
        check("funding evidence amount conflict refused", False)
    except Conflict:
        check("funding evidence amount conflict refused", True)

    # caps + allowlist-shaped validation
    try:
        system.propose("mock", "ok@example.com", 2501, "k-cap")
        check("per-payout cap $25 enforced", False)
    except Forbidden:
        check("per-payout cap $25 enforced", True)

    # happy path: propose -> verify -> approve -> dispatch -> job settles
    p = flow("ok@example.com", 500, "k-1")
    check("dispatch accepted -> PENDING", p["status"] == "PENDING")
    system.run_one_job()
    check("verification job settles", system.get_proposal(p["id"])["status"] == "SETTLED")
    intent_p = system.intents.get_intent(p["id"])
    check("intent settled with provider reference, cleared debited once",
          intent_p["status"] == "SETTLED"
          and intent_p["provider_reference"] == system.get_proposal(p["id"])["provider_ref"]
          and system.intents.cleared_balance() == 19500)
    try:
        system.dispatch(p["id"])
        check("duplicate dispatch blocked", False)
    except Conflict:
        check("duplicate dispatch blocked", True)

    # idempotency: same intent returns same, different intent conflicts
    again = system.propose("mock", "ok@example.com", 500, "k-1")
    check("idempotent re-propose returns original", again["id"] == p["id"])
    try:
        system.propose("mock", "ok@example.com", 600, "k-1")
        check("idempotency intent conflict blocked", False)
    except Conflict:
        check("idempotency intent conflict blocked", True)

    # wrong approval phrase refused; approval alone moves $0
    p2 = system.propose("mock", "ok@example.com", 100, "k-2")
    system.verify(p2["id"])
    try:
        system.approve(p2["id"], "SEND 1.00 USD TO someone-else@example.com VIA mock FOR " + p2["id"])
        check("wrong exact phrase refused", False)
    except Forbidden:
        check("wrong exact phrase refused", True)

    # definite rejection releases reserve exactly once
    p3 = flow("fail@example.com", 200, "k-3")
    check("definite rejection -> FAILED + release", p3["status"] == "FAILED")
    check("intent released and cleared funds returned",
          system.intents.get_intent(p3["id"])["status"] == "RELEASED"
          and system.intents.cleared_balance() == 19500)

    # ambiguous outcome freezes, reconcile by read-back settles, no re-dispatch
    p4 = flow("ambig@example.com", 300, "k-4")
    check("ambiguous outcome -> UNCERTAIN frozen", p4["status"] == "UNCERTAIN")
    r = system.reconcile(p4["id"])
    check("read-back reconcile settles", r["status"] == "SETTLED")

    # amount mismatch escalates, never auto-reverses or settles
    p5 = flow("mismatch@example.com", 400, "k-5")
    r = system.reconcile(p5["id"])
    check("amount mismatch -> ESCALATED", r["status"] == "ESCALATED")
    check("escalated intent stays RESERVED (funds frozen, not released)",
          system.intents.get_intent(p5["id"])["status"] == "RESERVED")

    # pending then verified via job
    p6 = flow("pending@example.com", 150, "k-6")
    for _ in range(10):
        if system.get_proposal(p6["id"])["status"] == "SETTLED":
            break
        system.run_one_job()
    check("pending -> verified via job", system.get_proposal(p6["id"])["status"] == "SETTLED")

    # webhook duplicate ignored; webhook triggers read-back, not blind finalize
    body = json.dumps({"id": "evt-1", "type": "mock.paid",
                       "proposal_id": p6["id"], "provider_ref": p6["provider_ref"]}).encode()
    first = system.handle_webhook("mock", {}, body)
    second = system.handle_webhook("mock", {}, body)
    check("webhook for settled proposal ignored, duplicate ignored",
          first["status"] == "ignored" and second["status"] == "duplicate_ignored")

    # tampered intent envelope blocks dispatch atomically (approval + reserve
    # roll back; proposal stays APPROVED and dispatchable after restore)
    p_tamper = system.propose("mock", "ok@example.com", 100, "k-tamper")
    system.verify(p_tamper["id"])
    system.approve(p_tamper["id"],
                   f"SEND 1.00 USD TO ok@example.com VIA mock FOR {p_tamper['id']}")
    conn = system.store.connect()
    orig_payload = conn.execute(
        "SELECT payload_json FROM payment_intents WHERE intent_id=?",
        (p_tamper["id"],)).fetchone()["payload_json"]
    tampered = json.loads(orig_payload)
    tampered["payment_intent"]["constraints"]["recipient_id"] = "evil@example.com"
    conn.execute("UPDATE payment_intents SET payload_json=? WHERE intent_id=?",
                 (json.dumps(tampered), p_tamper["id"]))
    conn.close()
    tb_before = trial_balance(system.store)
    try:
        system.dispatch(p_tamper["id"])
        check("tampered intent recipient blocks dispatch", False)
    except Forbidden:
        check("tampered intent recipient blocks dispatch", True)
    check("blocked dispatch rolled back approval/reserve/intent",
          system.get_proposal(p_tamper["id"])["status"] == "APPROVED"
          and system.intents.get_intent(p_tamper["id"])["status"] == "ACTIVE"
          and trial_balance(system.store) == tb_before)
    conn = system.store.connect()
    conn.execute("UPDATE payment_intents SET payload_json=? WHERE intent_id=?",
                 (orig_payload, p_tamper["id"]))
    conn.close()
    check("restored intent dispatches", system.dispatch(p_tamper["id"])["status"] == "PENDING")
    system.run_one_job()

    # concurrent dispatch of one approved proposal: exactly one wins
    p_race = system.propose("mock", "ok@example.com", 100, "k-race")
    system.verify(p_race["id"])
    system.approve(p_race["id"],
                   f"SEND 1.00 USD TO ok@example.com VIA mock FOR {p_race['id']}")
    calls_before = mock.create_calls
    outcomes = []
    def race_dispatch():
        try:
            outcomes.append(system.dispatch(p_race["id"])["status"])
        except Conflict:
            outcomes.append("CONFLICT")
    threads = [threading.Thread(target=race_dispatch) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    check("concurrent dispatch exactly one winner, one provider call",
          sorted(outcomes) == ["CONFLICT", "PENDING"]
          and mock.create_calls == calls_before + 1)
    system.run_one_job()

    # intent approval IDs are single-use across intents
    conn = system.store.connect()
    used_approval = conn.execute(
        "SELECT id FROM approvals WHERE proposal_id=?", (p["id"],)).fetchone()["id"]
    conn.close()
    system.intents.insert_intent(
        "int_standalone",
        make_payout_intent_payload("int_standalone", "mock", "ok@example.com", 100))
    reused = system.intents.consume_and_validate(
        "int_standalone", approval_id=used_approval, proposed_amount_minor=100,
        proposed_currency="USD", proposed_recipient_id="ok@example.com",
        reservation_active=True, human_approval_present=True)
    check("intent approval reuse across intents blocked",
          not reused.ok and "approval_already_used" in reused.reasons
          and system.intents.get_intent("int_standalone")["status"] == "ACTIVE")
    fresh = system.intents.consume_and_validate(
        "int_standalone", approval_id="apr_standalone_fresh",
        proposed_amount_minor=100, proposed_currency="USD",
        proposed_recipient_id="ok@example.com",
        reservation_active=True, human_approval_present=True)
    check("fresh intent approval consumes exactly once", fresh.ok)
    replay = system.intents.consume_and_validate(
        "int_standalone", approval_id="apr_standalone_replay",
        proposed_amount_minor=100, proposed_currency="USD",
        proposed_recipient_id="ok@example.com",
        reservation_active=True, human_approval_present=True)
    check("intent replay blocked", not replay.ok
          and "intent_already_consumed" in replay.reasons)

    # --- fix-everything audit regressions ---
    for bad_amount in (True, 100.0, "100"):
        try:
            system.propose("mock", "ok@example.com", bad_amount, f"k-bad-{bad_amount!r}")
            check(f"non-integer amount {bad_amount!r} refused", False)
        except AbsError:
            check(f"non-integer amount {bad_amount!r} refused", True)
    no_mock = System(Config(db_path=os.path.join(tmp, "nomock.db"),
                            owner_token="test-owner-token-123456"),
                     providers={"mock": MockProvider()}, allow_mock=False)
    try:
        no_mock.propose("mock", "ok@example.com", 100, "k-nomock")
        check("mock rail refused outside self-test", False)
    except Forbidden:
        check("mock rail refused outside self-test", True)
    try:
        system.verify(p["id"])  # already SETTLED
        check("verify of settled proposal refused", False)
    except Conflict:
        check("verify of settled proposal refused", True)
    try:
        with system.store.tx() as conn:
            post_journal(conn, p["id"], "settle", [
                ("2100:PAYOUT_RESERVE", 999, 0),
                ("1010:EXTERNAL_PAYOUT_CLEARED", 0, 999)])
        check("journal replay with different lines conflicts", False)
    except Conflict:
        check("journal replay with different lines conflicts", True)

    p_hook = system.propose("mock", "ok@example.com", 100, "k-hook-early")
    early = system.handle_webhook("mock", {}, json.dumps(
        {"id": "evt-early", "type": "mock.paid", "proposal_id": p_hook["id"],
         "provider_ref": "mock_early"}).encode())
    check("webhook before dispatch ignored, proposal untouched",
          early["status"] == "ignored"
          and system.get_proposal(p_hook["id"])["status"] == "PROPOSED")

    p_renew = system.propose("mock", "ok@example.com", 100, "k-renew")
    conn = system.store.connect()
    payload = json.loads(conn.execute(
        "SELECT payload_json FROM payment_intents WHERE intent_id=?",
        (p_renew["id"],)).fetchone()["payload_json"])
    payload["payment_intent"]["expires_at"] = iso(
        utcnow() - timedelta(hours=1))
    conn.execute("UPDATE payment_intents SET payload_json=? WHERE intent_id=?",
                 (json.dumps(payload), p_renew["id"]))
    conn.close()
    check("expired intent blocks READY",
          system.verify(p_renew["id"])["decision"] == "STOP_DO_NOT_SEND")
    system.renew_intent(p_renew["id"])
    check("renewed intent verifies READY (approval still separate)",
          system.verify(p_renew["id"])["decision"] == "READY_TO_REQUEST_APPROVAL"
          and system.get_proposal(p_renew["id"])["status"] == "PROPOSED")

    p_crash = flow("crash@example.com", 100, "k-crash")
    check("unexpected provider crash freezes UNCERTAIN + intent RESERVED",
          p_crash["status"] == "UNCERTAIN"
          and system.intents.get_intent(p_crash["id"])["status"] == "RESERVED")
    rejected = system._apply_terminal(p_crash["id"], "REJECTED", "test rejection")
    check("REJECTED releases intent and cleared funds",
          rejected["status"] == "REJECTED"
          and system.intents.get_intent(p_crash["id"])["status"] == "RELEASED")
    p_empty = flow("emptyref@example.com", 100, "k-emptyref")
    check("empty provider reference freezes UNCERTAIN, never PENDING",
          p_empty["status"] == "UNCERTAIN"
          and system.intents.get_intent(p_empty["id"])["status"] == "RESERVED")

    # daily cap: settled+held today = 500+200(failed, released)+300+400+150 = 1350 held/settled
    # fill toward $100 with $25 payouts until refusal
    refused = False
    for i in range(6):
        try:
            flow("ok@example.com", 2500, f"k-fill-{i}")
        except Forbidden:
            refused = True
            break
    check("daily cap $100 enforced", refused)

    check("cleared balance exact after all flows",
          system.intents.cleared_balance() == 10750)
    check("trial balance zero", trial_balance(system.store) == 0)
    check("audit hash chain valid", verify_audit_chain(system.store))
    check("mock create calls bounded (no blind retries)", mock.create_calls <= 12)

    # --- corrected webhook core wiring (separate system, fake PayPal) ---
    class FakePayPal:
        rail = "paypal"
        def __init__(self):
            self.records = {}       # proposal_id -> ProviderStatus
            self.next_ref = None
            self.verify_mode = "ok"
        def verify_readonly(self, proposal, store):
            return [{"name": "fake_paypal", "status": "pass",
                     "detail": "mock evidence, self-test only"}]
        def create_payout(self, proposal):
            ref = self.next_ref or ("BATCH-" + proposal["id"][-8:])
            self.next_ref = None
            self.records[proposal["id"]] = ProviderStatus(
                "VERIFIED", proposal["amount_cents"], "USD",
                proposal["destination"], "fake", provider_ref=ref)
            return ref
        def get_status(self, proposal):
            st = self.records.get(proposal["id"])
            if st is None:
                raise AmbiguousOutcome("fake ref not found")
            return st
        def set_status(self, proposal, status):
            old = self.records[proposal["id"]]
            self.records[proposal["id"]] = ProviderStatus(
                status, old.amount_cents, "USD", old.destination, "fake",
                provider_ref=old.provider_ref)
        def verify_webhook(self, headers, body):
            if self.verify_mode == "retry":
                raise RetryableWebhook("fake verification unavailable")
            if self.verify_mode == "invalid":
                raise Forbidden("fake signature invalid")
            return json.loads(body.decode())

    fake = FakePayPal()
    cfg2 = Config(db_path=os.path.join(tmp, "test2.db"),
                  owner_token="test-owner-token-123456",
                  live_enabled=True, understand=True, paypal_env="live",
                  allowlist={"paypal": {"ok@example.com"}, "stripe": set()})
    sys2 = System(cfg2, providers={"paypal": fake})
    sys2.credit_cleared_funding(10000, "fake-funding-1", "self-test")

    def flow2(cents, key):
        p = sys2.propose("paypal", "ok@example.com", cents, key)
        assert sys2.verify(p["id"])["decision"] == "READY_TO_REQUEST_APPROVAL"
        sys2.approve(p["id"],
                     f"SEND {money_str(cents)} USD TO ok@example.com VIA paypal FOR {p['id']}")
        return sys2.dispatch(p["id"])

    def pp_item(eid, etype, pid, batch, amount="5.00", receiver="ok@example.com"):
        return json.dumps({"id": eid, "event_type": etype, "resource": {
            "payout_batch_id": batch, "payout_item_id": "ITEM-1",
            "payout_item": {"sender_item_id": pid, "receiver": receiver,
                            "amount": {"value": amount, "currency": "USD"}}}}).encode()

    def inbox_status(eid):
        conn = sys2.store.connect()
        row = conn.execute("SELECT status FROM webhook_inbox WHERE event_id=?",
                           (eid,)).fetchone()
        conn.close()
        return row["status"] if row else None

    # batch DENIED resolves via batch_header and releases by read-back
    pb = flow2(500, "pp-batch")
    fake.set_status(pb, "FAILED")
    r = sys2.handle_webhook("paypal", {}, json.dumps(
        {"id": "pp-evt-batch-denied",
         "event_type": "PAYMENT.PAYOUTSBATCH.DENIED",
         "resource": {"batch_header": {"payout_batch_id": pb["provider_ref"]}}}).encode())
    check("batch DENIED webhook resolves via batch_header, releases",
          r["proposal_status"] == "FAILED"
          and sys2.intents.get_intent(pb["id"])["status"] == "RELEASED")

    # unknown sender_item_id never falls back to the batch proposal
    pu = flow2(500, "pp-unknown-sender")
    try:
        sys2.handle_webhook("paypal", {}, pp_item(
            "pp-evt-unknown", "PAYMENT.PAYOUTS-ITEM.SUCCEEDED",
            "prop_doesnotexist", pu["provider_ref"]))
        check("unknown sender_item_id -> 503 pending, no batch fallback", False)
    except RetryableWebhook:
        check("unknown sender_item_id -> 503 pending, no batch fallback",
              sys2.get_proposal(pu["id"])["status"] == "PENDING"
              and inbox_status("pp-evt-unknown") == "RECEIVED")
    sys2.run_one_job()  # settles pu by read-back job

    # early batch webhook (before dispatch record) retained, redrive settles it
    fake.next_ref = "BATCH-EARLY"
    try:
        sys2.handle_webhook("paypal", {}, json.dumps(
            {"id": "pp-evt-early", "event_type": "PAYMENT.PAYOUTSBATCH.DENIED",
             "resource": {"batch_header": {"payout_batch_id": "BATCH-EARLY"}}}).encode())
        check("early webhook retained pending", False)
    except RetryableWebhook:
        check("early webhook retained pending",
              inbox_status("pp-evt-early") == "RECEIVED")
    pe = flow2(500, "pp-early")
    fake.set_status(pe, "FAILED")
    counts = sys2.redrive_webhooks()
    check("redrive completes early batch event after dispatch",
          sys2.get_proposal(pe["id"])["status"] == "FAILED"
          and inbox_status("pp-evt-early") == "PROCESSED")

    # RETURNED after SETTLED reverses exactly once, cleared re-credited
    pr = flow2(500, "pp-return")
    for _ in range(10):
        if sys2.get_proposal(pr["id"])["status"] == "SETTLED":
            break
        sys2.run_one_job()
    assert sys2.get_proposal(pr["id"])["status"] == "SETTLED"
    cleared_before = sys2.intents.cleared_balance()
    fake.set_status(pr, "RETURNED")
    r = sys2.handle_webhook("paypal", {}, pp_item(
        "pp-evt-returned", "PAYMENT.PAYOUTS-ITEM.RETURNED", pr["id"],
        pr["provider_ref"]))
    r2 = sys2.handle_webhook("paypal", {}, pp_item(
        "pp-evt-returned-2", "PAYMENT.PAYOUTS-ITEM.RETURNED", pr["id"],
        pr["provider_ref"]))
    check("RETURNED after SETTLED reverses settlement exactly once",
          r["proposal_status"] == "RETURNED" and r2["status"] == "ignored"
          and sys2.intents.get_intent(pr["id"])["status"] == "RETURNED"
          and sys2.intents.cleared_balance() == cleared_before + 500
          and trial_balance(sys2.store) == 0)

    # HELD/BLOCKED read-back stays pending; reservation not released
    ph = flow2(500, "pp-held")
    fake.set_status(ph, "PENDING")  # provider maps HELD/BLOCKED -> PENDING
    r = sys2.handle_webhook("paypal", {}, pp_item(
        "pp-evt-held", "PAYMENT.PAYOUTS-ITEM.HELD", ph["id"], ph["provider_ref"]))
    check("HELD webhook leaves payout pending, intent RESERVED",
          r["proposal_status"] == "PENDING"
          and sys2.intents.get_intent(ph["id"])["status"] == "RESERVED")

    # amount mismatch in webhook freezes, never settles
    pm = flow2(500, "pp-mismatch")
    r = sys2.handle_webhook("paypal", {}, pp_item(
        "pp-evt-mismatch", "PAYMENT.PAYOUTS-ITEM.SUCCEEDED", pm["id"],
        pm["provider_ref"], amount="500.00"))
    check("webhook amount mismatch freezes escalated + dead-letter",
          r["status"] == "conflict_frozen"
          and sys2.get_proposal(pm["id"])["status"] == "ESCALATED"
          and inbox_status("pp-evt-mismatch") == "DEAD")

    # unknown event type acks instead of retry-looping
    r = sys2.handle_webhook("paypal", {}, json.dumps(
        {"id": "pp-evt-unknown-type", "event_type": "PAYMENT.CAPTURE.COMPLETED",
         "resource": {}}).encode())
    check("unknown PayPal event acknowledged",
          r["status"] == "acknowledged"
          and inbox_status("pp-evt-unknown-type") == "PROCESSED")

    # verification: transient 503 vs definitive invalid 403
    fake.verify_mode = "retry"
    try:
        sys2.handle_webhook("paypal", {}, pp_item(
            "pp-evt-v1", "PAYMENT.PAYOUTS-ITEM.SUCCEEDED", ph["id"],
            ph["provider_ref"]))
        check("transient verification failure -> 503", False)
    except RetryableWebhook as e:
        check("transient verification failure -> 503", e.status == 503)
    fake.verify_mode = "invalid"
    try:
        sys2.handle_webhook("paypal", {}, pp_item(
            "pp-evt-v2", "PAYMENT.PAYOUTS-ITEM.SUCCEEDED", ph["id"],
            ph["provider_ref"]))
        check("invalid signature -> 403", False)
    except Forbidden as e:
        check("invalid signature -> 403", e.status == 403)
    fake.verify_mode = "ok"

    # real PayPalProvider read-back classification (mocked transport)
    pp = PayPalProvider(Config(paypal_env="live", paypal_webhook_id="WH-test"))
    def fake_call(item_status, batch="PROCESSING", value="5.00"):
        return lambda method, path, body=None, extra=None: (200, {
            "batch_header": {"batch_status": batch},
            "items": [{"transaction_status": item_status,
                       "payout_item": {"sender_item_id": "prop_x",
                                       "receiver": "ok@example.com",
                                       "amount": {"value": value,
                                                  "currency": "USD"}}}]})
    prop_x = {"id": "prop_x", "provider_ref": "BATCH-X"}
    cases = [("BLOCKED", "PENDING"), ("HELD", "PENDING"),
             ("UNCLAIMED", "PENDING"), ("REFUNDED", "RETURNED"),
             ("RETURNED", "RETURNED"), ("DENIED", "FAILED"),
             ("FAILED", "FAILED")]
    ok_cases = True
    for item_status, want in cases:
        pp._call = fake_call(item_status)
        ok_cases = ok_cases and pp.get_status(prop_x).status == want
    pp._call = fake_call("SUCCESS", batch="SUCCESS")
    ok_cases = ok_cases and pp.get_status(prop_x).status == "VERIFIED"
    pp._call = fake_call("SUCCESS", batch="SUCCESS", value="not-money")
    ok_cases = ok_cases and pp.get_status(prop_x).status == "UNKNOWN"
    check("PayPal read-back classification (BLOCKED/HELD hold, REFUNDED returns)",
          ok_cases)
    check("webhook wiring trial balance zero + audit chain valid",
          trial_balance(sys2.store) == 0 and verify_audit_chain(sys2.store))

    # --- fix-to-the-max audit regressions ---
    cfg_clamp = Config(db_path=os.path.join(tmp, "clamp.db"),
                       max_per_payout=999999, max_per_day=999999,
                       live_enabled="false", understand="false",
                       allowlist={"paypal": {"REPLACE_ME", "Ok@Example.com"}})
    check("config caps clamp to hard ceilings, string gates stay closed",
          cfg_clamp.max_per_payout == HARD_MAX_PER_PAYOUT_CENTS
          and cfg_clamp.max_per_day == HARD_MAX_PER_DAY_CENTS
          and not cfg_clamp.live_gates_open()
          and cfg_clamp.destination_allowed("paypal", "ok@example.com")
          and not cfg_clamp.destination_allowed("paypal", "REPLACE_ME"))
    money_ok = True
    for bad in ("1e999999", "9" * 100, "1.005", "-1", "NaN"):
        try:
            dollars_to_minor(bad)
            money_ok = False
        except (ValueError, TypeError):
            pass
    check("strict money parsing rejects huge/rounding/negative amounts",
          money_ok and dollars_to_minor("5.00") == 500)
    try:
        sys2.propose("paypal", "ok@example.com\nSEND", 100, "pp-control")
        check("control characters in destination refused", False)
    except AbsError:
        check("control characters in destination refused", True)
    try:
        system._apply_terminal(p_hook["id"], "FAILED", "test undispatched")
        check("terminal apply on undispatched proposal refused", False)
    except Conflict:
        check("terminal apply on undispatched proposal refused",
              system.get_proposal(p_hook["id"])["status"] == "PROPOSED")
    # malformed provider read-backs classify, never crash reconcile
    sp = StripeProvider(Config(stripe_webhook_secret="whsec_test123456"))
    sp._call = lambda m, path, form=None, extra=None: (200, {
        "status": "paid", "amount": None, "currency": "usd",
        "destination": {"id": "ba_1"}, "id": "po_1"})
    st = sp.get_status({"provider_ref": "po_1"})
    pp_bad = PayPalProvider(Config(paypal_env="live"))
    pp_bad._call = lambda m, path, body=None, extra=None: (200, {
        "batch_header": "x", "items": "x"})
    try:
        pp_bad.get_status({"id": "prop_x", "provider_ref": "B"})
        malformed_ok = False
    except AmbiguousOutcome:
        malformed_ok = True
    check("malformed Stripe/PayPal read-backs classify safely",
          st.amount_cents == -1 and st.destination == "" and malformed_ok)
    # unknown Stripe event acks; malformed metadata does not crash
    class FakeStripe:
        rail = "stripe"
        def verify_webhook(self, headers, body):
            return json.loads(body.decode())
    sys3 = System(Config(db_path=os.path.join(tmp, "test3.db"),
                         owner_token="test-owner-token-123456"),
                  providers={"stripe": FakeStripe()})
    r = sys3.handle_webhook("stripe", {}, json.dumps(
        {"id": "evt-stripe-unknown", "type": "charge.succeeded",
         "data": {"object": {"metadata": "x", "id": "ch_1"}}}).encode())
    check("unknown Stripe event acknowledged, malformed metadata safe",
          r["status"] == "acknowledged")
    # job crash requeues instead of stranding the claim
    pj = flow2(100, "pp-job-crash")
    orig_get = fake.get_status
    fake.get_status = lambda proposal: (_ for _ in ()).throw(
        RuntimeError("read-back exploded"))
    # reconcile escalates on provider crash; job completes, proposal frozen
    sys2.run_one_job()
    fake.get_status = orig_get
    check("provider read-back crash escalates frozen, job not stranded",
          sys2.get_proposal(pj["id"])["status"] in ("ESCALATED", "PENDING")
          and sys2.intents.get_intent(pj["id"])["status"] == "RESERVED")
    counts = sys2.redrive_webhooks()
    check("redrive reports pending/dead/legacy counts",
          "pending" in counts and "dead" in counts
          and "legacy_no_payload" in counts)

    failed = [n for n, ok in passed if not ok]
    print(f"\n{len(passed) - len(failed)}/{len(passed)} PASS; $0 real moved (mock only)")
    return 1 if failed else 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="ABS V2 corrected merged payout system")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("self-test")
    v = sub.add_parser("verify")
    v.add_argument("--rail", required=True)
    v.add_argument("--destination", required=True)
    v.add_argument("--amount-cents", type=int, required=True)
    v.add_argument("--idempotency-key", default=None)
    f = sub.add_parser("fund-cleared")
    f.add_argument("--amount-cents", type=int, required=True)
    f.add_argument("--evidence-ref", required=True)
    f.add_argument("--source", default="")
    r = sub.add_parser("renew-intent")
    r.add_argument("--proposal-id", required=True)
    sub.add_parser("redrive-webhooks")
    s = sub.add_parser("serve")
    s.add_argument("--addr", default="127.0.0.1:8080")
    args = parser.parse_args(argv)

    if args.cmd == "self-test":
        return self_test()
    cfg = Config()
    system = System(cfg)
    if args.cmd == "verify":
        key = args.idempotency_key or ("verify-" + uuid.uuid4().hex)
        try:
            proposal = system.propose(args.rail, args.destination, args.amount_cents, key)
        except AbsError as e:
            print(json.dumps({"decision": "STOP_DO_NOT_SEND", "error": str(e),
                              "live_payouts_disabled": not cfg.live_gates_open(),
                              "eligible_to_request_approval": False,
                              "money_moved_cents": 0}, indent=2))
            return 2
        report = system.verify(proposal["id"])
        print(json.dumps(report, indent=2))
        return 0 if report["eligible_to_request_approval"] else 2
    if args.cmd == "fund-cleared":
        try:
            print(json.dumps(system.credit_cleared_funding(
                args.amount_cents, args.evidence_ref, args.source), indent=2))
            return 0
        except AbsError as e:
            print(json.dumps({"error": str(e), "money_moved_cents": 0}, indent=2))
            return 2
    if args.cmd == "renew-intent":
        try:
            print(json.dumps(system.renew_intent(args.proposal_id), indent=2))
            return 0
        except AbsError as e:
            print(json.dumps({"error": str(e), "money_moved_cents": 0}, indent=2))
            return 2
    if args.cmd == "redrive-webhooks":
        print(json.dumps(system.redrive_webhooks(), indent=2))
        return 0
    if args.cmd == "serve":
        try:
            serve(system, args.addr)
        except AbsError as e:
            print(json.dumps({"error": str(e), "money_moved_cents": 0}, indent=2))
            return 2
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
