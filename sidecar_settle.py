#!/usr/bin/env python3
"""Corrected x402 sidecar settle endpoint (stdlib only, live OFF by default).

The Next.js proxy (lib/x402.ts) forwards a payer's x402 v2
PAYMENT-SIGNATURE header here. This service is the only place that talks
to the facilitator (PayAI): exact-terms validation against server-built
requirements, durable attempt binding, facilitator verify, then settle,
receipt persisted before returning.

Standing rules enforced here:
  * Live settlement is disabled unless SIDECAR_LIVE_ENABLED=true is set
    explicitly. Default: every authenticated call gets 503 live_disabled
    and the facilitator is never contacted. $0 moves.
  * Verification and sending are split inside the flow: verify first;
    settle only on isValid. A failed verify never reaches settle.
  * Amount is exact (==), recipient is exact, payer != recipient
    (self-pay is circular, not income), validity window is capped.
  * One payment proof settles for one audit only. Same proof + different
    audit, same authorizer+nonce with a different proof, or same
    idempotency key with different content are all 409 conflicts.
  * Any ambiguity after the settle call starts (timeout, 429/5xx, bad
    JSON, success without a tx hash, payer/amount/network mismatch,
    nonce-already-used) freezes the attempt as settlement_unknown.
    It is never blind-retried; reconcile by idempotency key / tx hash.
  * Facilitator unavailability *before* settle (verify transport error,
    verify 429/5xx, facilitator auth failure) is definite: nothing was
    settled, and the same idempotency key may retry. A fresh signature
    is never needed for that retry.

Mounting (FastAPI, in the existing verifier app): see README.md.
The handler is framework-agnostic and synchronous; call it via
run_in_threadpool from async routes.

Config check without secrets in output:
    python3 sidecar_settle.py --check-config
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import sqlite3
import sys
import threading
import uuid
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Mapping, Optional, Tuple

BASE_NETWORK = "eip155:8453"
BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
ZERO_ADDRESS = "0x" + "0" * 40

_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_TX_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_NONCE_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_AUDIT_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
_SAFE_REASON_RE = re.compile(r"^[a-z0-9_ .:-]{1,80}$")
_MAX_BODY_BYTES = 32_768
_MAX_SIGNATURE_HEADER_CHARS = 16_384


class FacilitatorTransportError(Exception):
    """Network/timeout/bad-JSON talking to the facilitator."""


# A facilitator callable takes the x402 body and returns (status, body|None).
# It raises FacilitatorTransportError on transport failure.
FacilitatorCall = Callable[[dict], Tuple[int, Optional[dict]]]


@dataclass
class SidecarConfig:
    token: str
    pay_to: str
    amount_atomic: str = "500000"
    asset: str = BASE_USDC
    network: str = BASE_NETWORK
    live_enabled: bool = False
    max_window_seconds: int = 300
    min_remaining_seconds: int = 5
    max_timeout_seconds: int = 60
    db_path: str = "sidecar_attempts.db"

    def __post_init__(self) -> None:
        if not isinstance(self.token, str) or len(self.token) < 32:
            raise ValueError("sidecar token must be at least 32 characters")
        if not _ADDRESS_RE.match(self.pay_to or "") or self.pay_to.lower() == ZERO_ADDRESS:
            raise ValueError("pay_to must be a non-zero EVM address")
        if not re.fullmatch(r"[1-9][0-9]*", self.amount_atomic or ""):
            raise ValueError("amount_atomic must be a positive integer string")
        if self.network == BASE_NETWORK and (self.asset or "").lower() != BASE_USDC.lower():
            raise ValueError("asset must be native Base USDC for eip155:8453")
        if not _ADDRESS_RE.match(self.asset or ""):
            raise ValueError("asset must be an EVM address")
        if self.max_window_seconds <= 0 or self.min_remaining_seconds < 0:
            raise ValueError("invalid validity window configuration")


class HttpFacilitator:
    """PayAI-style facilitator over HTTPS using only the stdlib.

    For a Coinbase CDP facilitator, per-request JWT headers are required;
    inject a custom callable instead (see README) rather than weakening
    this client.
    """

    def __init__(self, base_url: str, timeout_seconds: float = 20.0):
        base_url = (base_url or "").rstrip("/")
        if not (base_url.startswith("https://")
                or base_url.startswith("http://localhost")
                or base_url.startswith("http://127.0.0.1")):
            raise ValueError("facilitator URL must be https (http only for localhost)")
        self.base_url = base_url
        self.timeout = timeout_seconds

    def _post(self, path: str, body: dict) -> Tuple[int, Optional[dict]]:
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=json.dumps(body).encode("utf-8"),
            headers={"content-type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as res:
                raw = res.read(65_537)
                status = res.status
        except urllib.error.HTTPError as exc:
            raw = exc.read(65_537)
            status = exc.code
        except Exception as exc:  # timeout, DNS, TLS, reset: ambiguous for settle
            raise FacilitatorTransportError(str(type(exc).__name__)) from None
        if len(raw) > 65_536:
            return status, None
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception:
            return status, None
        return status, parsed if isinstance(parsed, dict) else None

    def verify(self, body: dict) -> Tuple[int, Optional[dict]]:
        return self._post("/verify", body)

    def settle(self, body: dict) -> Tuple[int, Optional[dict]]:
        return self._post("/settle", body)


def _now() -> int:
    return int(time.time())


def _safe_reason(value: object) -> Optional[str]:
    if isinstance(value, str) and _SAFE_REASON_RE.match(value):
        return value
    return None


class SidecarSettleService:
    def __init__(
        self,
        config: SidecarConfig,
        facilitator_verify: FacilitatorCall,
        facilitator_settle: FacilitatorCall,
        clock: Callable[[], int] = _now,
    ):
        self.config = config
        self._verify = facilitator_verify
        self._settle = facilitator_settle
        self._clock = clock
        self._lock = threading.Lock()
        # :memory: needs a shared-cache URI plus an anchor connection,
        # or every per-operation connection would see an empty database.
        self._memory_uri = None
        self._anchor = None
        if config.db_path == ":memory:":
            self._memory_uri = f"file:sidecar-{uuid.uuid4().hex}?mode=memory&cache=shared"
            self._anchor = sqlite3.connect(self._memory_uri, uri=True)
        self._init_db()

    # -- storage ---------------------------------------------------------
    def _connect(self) -> sqlite3.Connection:
        if self._memory_uri:
            conn = sqlite3.connect(self._memory_uri, timeout=10.0, uri=True)
        else:
            conn = sqlite3.connect(self.config.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        if self.config.db_path != ":memory:":
            conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sidecar_attempts (
                    idempotency_key TEXT PRIMARY KEY,
                    payment_hash    TEXT NOT NULL UNIQUE,
                    authorizer      TEXT NOT NULL,
                    nonce           TEXT NOT NULL,
                    audit_sha256    TEXT NOT NULL,
                    state           TEXT NOT NULL,
                    phase           TEXT NOT NULL,
                    receipt_json    TEXT,
                    error_code      TEXT,
                    created_at      INTEGER NOT NULL,
                    updated_at      INTEGER NOT NULL,
                    UNIQUE(authorizer, nonce)
                )
                """
            )

    def _update(self, key: str, state: str, phase: str,
                receipt: Optional[dict] = None, error: Optional[str] = None) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE sidecar_attempts SET state=?, phase=?, receipt_json=?, "
                "error_code=?, updated_at=? WHERE idempotency_key=?",
                (state, phase,
                 json.dumps(receipt) if receipt is not None else None,
                 error, self._clock(), key),
            )

    # -- helpers ---------------------------------------------------------
    def _authorized(self, headers: Mapping[str, str]) -> bool:
        supplied = ""
        for name, value in headers.items():
            if name.lower() == "x-sidecar-token":
                supplied = value or ""
                break
        return bool(supplied) and hmac.compare_digest(supplied, self.config.token)

    def _requirements(self) -> dict:
        return {
            "scheme": "exact",
            "network": self.config.network,
            "amount": self.config.amount_atomic,
            "asset": self.config.asset,
            "payTo": self.config.pay_to,
            "maxTimeoutSeconds": self.config.max_timeout_seconds,
            "extra": {"name": "USD Coin", "version": "2"},
        }

    def _decode_and_validate(self, sig_header: str) -> Tuple[Optional[dict], Optional[Tuple[int, dict]]]:
        """Return (payment_payload, None) or (None, (status, error_body))."""
        def reject(code: str) -> Tuple[None, Tuple[int, dict]]:
            return None, (402, {"error": code, "settlement_unknown": False})

        if not isinstance(sig_header, str) or not (16 <= len(sig_header) <= _MAX_SIGNATURE_HEADER_CHARS):
            return reject("bad_payment_payload")
        padded = sig_header.strip()
        padded += "=" * (-len(padded) % 4)
        try:
            payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        except Exception:
            return reject("bad_payment_payload")
        if not isinstance(payload, dict) or payload.get("x402Version") != 2:
            return reject("bad_payment_payload")

        req = self._requirements()
        accepted = payload.get("accepted")
        if accepted is not None:
            if not isinstance(accepted, dict):
                return reject("accepted_terms_mismatch")
            for f in ("scheme", "network", "amount"):
                if str(accepted.get(f)) != str(req[f]):
                    return reject("accepted_terms_mismatch")
            for f in ("asset", "payTo"):
                if str(accepted.get(f, "")).lower() != str(req[f]).lower():
                    return reject("accepted_terms_mismatch")
            extra = accepted.get("extra")
            if isinstance(extra, dict) and extra:
                # The EIP-712 domain name for Base USDC is "USD Coin".
                if extra.get("name") != "USD Coin" or str(extra.get("version")) != "2":
                    return reject("accepted_terms_mismatch")

        inner = payload.get("payload")
        if not isinstance(inner, dict):
            return reject("bad_payment_payload")
        signature = inner.get("signature")
        if (not isinstance(signature, str) or not signature.startswith("0x")
                or len(signature) < 4 or len(signature) > 8192
                or not re.fullmatch(r"0x[0-9a-fA-F]+", signature)
                or len(signature) % 2 != 0):
            return reject("bad_payment_payload")
        auth = inner.get("authorization")
        if not isinstance(auth, dict):
            return reject("bad_payment_payload")

        authorizer = auth.get("from")
        to = auth.get("to")
        value = auth.get("value")
        nonce = auth.get("nonce")
        if not isinstance(authorizer, str) or not _ADDRESS_RE.match(authorizer):
            return reject("bad_authorization")
        if authorizer.lower() == ZERO_ADDRESS:
            return reject("bad_authorization")
        if not isinstance(to, str) or to.lower() != self.config.pay_to.lower():
            return reject("wrong_pay_to")
        if authorizer.lower() == self.config.pay_to.lower():
            return reject("self_payment_not_accepted")
        if str(value) != self.config.amount_atomic:
            return reject("amount_mismatch")
        if not isinstance(nonce, str) or not _NONCE_RE.match(nonce):
            return reject("bad_authorization")
        try:
            valid_after = int(str(auth.get("validAfter")))
            valid_before = int(str(auth.get("validBefore")))
        except (TypeError, ValueError):
            return reject("bad_authorization")
        now = self._clock()
        if valid_after >= now:
            return reject("not_yet_valid")
        if valid_before <= now + self.config.min_remaining_seconds:
            return reject("expired_or_expiring")
        if valid_before - valid_after > self.config.max_window_seconds:
            return reject("validity_window_too_long")
        return payload, None

    def _existing_decision(self, row: sqlite3.Row, payment_hash: str,
                           audit: str) -> Optional[Tuple[int, dict]]:
        """Decision for a replayed/conflicting attempt, or None to re-claim."""
        if row["payment_hash"] != payment_hash or row["audit_sha256"] != audit:
            return 409, {"error": "idempotency_conflict", "settlement_unknown": False}
        state = row["state"]
        if state == "SETTLED":
            receipt = json.loads(row["receipt_json"])
            receipt["idempotent_replay"] = True
            return 200, receipt
        if state in ("PROCESSING", "FROZEN"):
            return 409, {"error": "settlement_unknown", "settlement_unknown": True,
                         "idempotency_key": row["idempotency_key"]}
        if state == "FAILED":
            return 402, {"error": row["error_code"] or "payment_rejected",
                         "settlement_unknown": False}
        if state == "RETRYABLE":
            return None  # same key + same proof: re-claim below
        return 409, {"error": "settlement_unknown", "settlement_unknown": True}

    # -- main entry points -------------------------------------------------
    def handle_settle(self, headers: Mapping[str, str], raw_body: bytes) -> Tuple[int, dict]:
        if not self._authorized(headers):
            return 401, {"error": "unauthorized", "settlement_unknown": False}
        if not self.config.live_enabled:
            return 503, {"error": "live_disabled", "settlement_unknown": False}
        if not isinstance(raw_body, (bytes, bytearray)) or len(raw_body) > _MAX_BODY_BYTES:
            return 400, {"error": "bad_request", "settlement_unknown": False}
        try:
            body = json.loads(bytes(raw_body).decode("utf-8"))
        except Exception:
            return 400, {"error": "bad_request", "settlement_unknown": False}
        if not isinstance(body, dict):
            return 400, {"error": "bad_request", "settlement_unknown": False}

        sig_header = body.get("signature")
        audit = body.get("audit_sha256")
        idem_key = body.get("idempotency_key")
        if not isinstance(audit, str) or not _AUDIT_RE.match(audit):
            return 400, {"error": "bad_audit_sha256", "settlement_unknown": False}
        audit = audit.lower()
        if not isinstance(idem_key, str) or not _IDEMPOTENCY_RE.match(idem_key):
            return 400, {"error": "bad_idempotency_key", "settlement_unknown": False}

        payload, error = self._decode_and_validate(sig_header)
        if error is not None:
            return error
        auth = payload["payload"]["authorization"]
        authorizer = auth["from"].lower()
        nonce = auth["nonce"].lower()
        payment_hash = hashlib.sha256(sig_header.strip().encode("utf-8")).hexdigest()

        # Claim the attempt atomically BEFORE any facilitator call.
        now = self._clock()
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM sidecar_attempts WHERE idempotency_key=?", (idem_key,)
            ).fetchone()
            if row is not None:
                decision = self._existing_decision(row, payment_hash, audit)
                if decision is not None:
                    conn.execute("COMMIT")
                    return decision
                conn.execute(
                    "UPDATE sidecar_attempts SET state='PROCESSING', phase='claimed', "
                    "error_code=NULL, updated_at=? WHERE idempotency_key=?",
                    (now, idem_key),
                )
            else:
                clash = conn.execute(
                    "SELECT * FROM sidecar_attempts WHERE payment_hash=? "
                    "OR (authorizer=? AND nonce=?)",
                    (payment_hash, authorizer, nonce),
                ).fetchone()
                if clash is not None:
                    conn.execute("COMMIT")
                    if clash["payment_hash"] == payment_hash:
                        return 409, {"error": "payment_already_used_for_different_request",
                                     "settlement_unknown": False}
                    return 409, {"error": "authorization_nonce_reuse",
                                 "settlement_unknown": False}
                conn.execute(
                    "INSERT INTO sidecar_attempts (idempotency_key, payment_hash, "
                    "authorizer, nonce, audit_sha256, state, phase, created_at, updated_at) "
                    "VALUES (?,?,?,?,?,'PROCESSING','claimed',?,?)",
                    (idem_key, payment_hash, authorizer, nonce, audit, now, now),
                )
            conn.execute("COMMIT")

        facilitator_body = {
            "x402Version": 2,
            "paymentPayload": payload,
            "paymentRequirements": self._requirements(),
        }

        # Step 1: verify. No money moves here.
        try:
            v_status, v_body = self._verify(facilitator_body)
        except FacilitatorTransportError:
            self._update(idem_key, "RETRYABLE", "verify_unavailable",
                         error="facilitator_unavailable")
            return 503, {"error": "facilitator_unavailable", "settlement_unknown": False,
                         "retryable_same_key": True, "idempotency_key": idem_key}
        if v_status == 429 or v_status >= 500 or v_body is None:
            self._update(idem_key, "RETRYABLE", "verify_unavailable",
                         error="facilitator_unavailable")
            return 503, {"error": "facilitator_unavailable", "settlement_unknown": False,
                         "retryable_same_key": True, "idempotency_key": idem_key}
        if v_status in (401, 403):
            self._update(idem_key, "RETRYABLE", "verify_auth_failed",
                         error="facilitator_auth_failed")
            return 502, {"error": "facilitator_auth_failed", "settlement_unknown": False,
                         "retryable_same_key": True, "idempotency_key": idem_key}
        if v_status != 200 or v_body.get("isValid") is not True:
            self._update(idem_key, "FAILED", "verify_rejected",
                         error="payment_verification_failed")
            out = {"error": "payment_verification_failed", "settlement_unknown": False}
            reason = _safe_reason(v_body.get("invalidReason"))
            if reason:
                out["details"] = reason
            return 402, out
        v_payer = v_body.get("payer")
        if v_payer is not None and str(v_payer).lower() != authorizer:
            self._update(idem_key, "FAILED", "verify_payer_mismatch",
                         error="facilitator_payer_mismatch")
            return 502, {"error": "facilitator_payer_mismatch", "settlement_unknown": False}

        # Step 2: settle. From here, ambiguity freezes — never blind-retry.
        self._update(idem_key, "PROCESSING", "settle_attempted")
        try:
            s_status, s_body = self._settle(facilitator_body)
        except FacilitatorTransportError:
            self._update(idem_key, "FROZEN", "settle_unknown", error="settlement_unknown")
            return 503, {"error": "settlement_unknown", "settlement_unknown": True,
                         "idempotency_key": idem_key}
        if s_status == 429 or s_status >= 500 or s_body is None or s_status in (401, 403):
            self._update(idem_key, "FROZEN", "settle_unknown", error="settlement_unknown")
            return 503, {"error": "settlement_unknown", "settlement_unknown": True,
                         "idempotency_key": idem_key}
        if s_status != 200 or s_body.get("success") is not True:
            reason = _safe_reason(s_body.get("errorReason")) or ""
            if "nonce" in reason or "already" in reason:
                # Authorization already consumed on-chain: funds may have
                # moved to payTo outside this attempt. Reconcile, don't fail.
                self._update(idem_key, "FROZEN", "settle_nonce_consumed",
                             error="settlement_unknown")
                return 503, {"error": "settlement_unknown", "settlement_unknown": True,
                             "idempotency_key": idem_key}
            self._update(idem_key, "FAILED", "settle_rejected", error="settlement_failed")
            out = {"error": "settlement_failed", "settlement_unknown": False}
            if reason:
                out["details"] = reason
            return 402, out

        tx = s_body.get("transaction")
        payer = s_body.get("payer")
        amount = s_body.get("amount")
        network = s_body.get("network")
        if (not isinstance(tx, str) or not _TX_RE.match(tx)
                or (payer is not None and str(payer).lower() != authorizer)
                or (amount is not None and str(amount) != self.config.amount_atomic)
                or (network is not None and str(network) != self.config.network)):
            self._update(idem_key, "FROZEN", "settle_unconfirmed",
                         error="settlement_unknown")
            return 503, {"error": "settlement_unknown", "settlement_unknown": True,
                         "idempotency_key": idem_key}

        receipt = {
            "status": "succeeded",
            "rail": "x402",
            "tx": tx,
            "audit_sha256": audit,
            "amount_atomic": self.config.amount_atomic,
            "pay_to": self.config.pay_to,
            "payer": auth["from"],
            "network": self.config.network,
            "idempotency_key": idem_key,
        }
        try:
            self._update(idem_key, "SETTLED", "settled", receipt=receipt)
        except sqlite3.Error:
            return 503, {"error": "settlement_record_failed", "settlement_unknown": True,
                         "tx": tx, "idempotency_key": idem_key}
        return 200, receipt

    def handle_reconcile(self, headers: Mapping[str, str],
                         idempotency_key: str) -> Tuple[int, dict]:
        """Read-only state lookup for a frozen/unknown attempt."""
        if not self._authorized(headers):
            return 401, {"error": "unauthorized", "settlement_unknown": False}
        if not isinstance(idempotency_key, str) or not _IDEMPOTENCY_RE.match(idempotency_key):
            return 400, {"error": "bad_idempotency_key", "settlement_unknown": False}
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM sidecar_attempts WHERE idempotency_key=?",
                (idempotency_key,),
            ).fetchone()
        if row is None:
            return 404, {"error": "attempt_not_found", "settlement_unknown": False}
        return self._existing_decision(row, row["payment_hash"], row["audit_sha256"]) or (
            503, {"error": "facilitator_unavailable", "settlement_unknown": False,
                  "retryable_same_key": True, "idempotency_key": idempotency_key})


def service_from_env(env: Mapping[str, str] = os.environ) -> SidecarSettleService:
    config = SidecarConfig(
        token=env.get("X402_SIDECAR_TOKEN", ""),
        pay_to=env.get("PAY_TO_ADDRESS", ""),
        amount_atomic=env.get("PRICE_ATOMIC", "500000"),
        asset=env.get("USDC_ASSET", BASE_USDC),
        network=env.get("X402_NETWORK", BASE_NETWORK),
        # Live settlement requires this exact opt-in. Anything else is off.
        live_enabled=env.get("SIDECAR_LIVE_ENABLED") == "true",
        db_path=env.get("SIDECAR_DB_PATH", "sidecar_attempts.db"),
    )
    facilitator = HttpFacilitator(env.get("FACILITATOR_URL", "https://facilitator.payai.network"))
    return SidecarSettleService(config, facilitator.verify, facilitator.settle)


def check_config(env: Mapping[str, str] = os.environ) -> list:
    """PASS/FAIL lines only. Never prints secret values."""
    lines = []
    token = env.get("X402_SIDECAR_TOKEN", "")
    lines.append(f"{'PASS' if len(token) >= 32 else 'FAIL'} X402_SIDECAR_TOKEN present (>=32 chars)")
    pay_to = env.get("PAY_TO_ADDRESS", "")
    ok = bool(_ADDRESS_RE.match(pay_to)) and pay_to.lower() != ZERO_ADDRESS
    lines.append(f"{'PASS' if ok else 'FAIL'} PAY_TO_ADDRESS is a non-zero EVM address")
    amount = env.get("PRICE_ATOMIC", "500000")
    lines.append(f"{'PASS' if re.fullmatch(r'[1-9][0-9]*', amount or '') else 'FAIL'} "
                 f"PRICE_ATOMIC positive integer ({amount if amount.isdigit() else 'invalid'})")
    facilitator = env.get("FACILITATOR_URL", "https://facilitator.payai.network")
    lines.append(f"{'PASS' if facilitator.startswith('https://') else 'FAIL'} FACILITATOR_URL is https")
    live = env.get("SIDECAR_LIVE_ENABLED") == "true"
    lines.append(f"{'WARN' if live else 'PASS'} live settlement "
                 f"{'ENABLED (separate exact approval required)' if live else 'disabled (default)'}")
    return lines


if __name__ == "__main__":
    if "--check-config" in sys.argv:
        for line in check_config():
            print(line)
    else:
        print(__doc__)
