"""
Deterministic Double-Entry Verifier (x402) — patched Dec 26, 2026.

Changes from the pasted version:
  * Removed the trailing static-bearer fragment after uvicorn.run() — it was
    an IndentationError, so that file could not import at all.
  * CDP auth is per-request JWT minting (CDP tokens expire in 120s and are
    bound to one method+host+path; a stored FACILITATOR_BEARER_TOKEN cannot
    work). Auto-detects EC P-256 PEM (ES256) vs base64 Ed25519 (EdDSA).
  * Fail-closed config: invalid/placeholder PAY_TO, network/asset mismatch,
    or a non-positive PRICE_ATOMIC -> 503, never a payment offer.
  * Idempotency is bound to the request body (same payment + different
    entries -> 409), replay returns the original receipt, and the paid path
    is serialized so concurrent duplicates cannot both settle.
  * Facilitator 401 -> 502 (our config error, not a payer 402); settle
    timeout -> 503 settlement_unknown (freeze, reconcile, never blind-retry);
    success without a tx hash or with amount/network mismatch -> 502
    settlement_unconfirmed, nothing credited as settled.
  * Decimal('NaN')/Infinity amounts -> 400 instead of an uncaught 500.

Render -> Environment (secrets there only, never in chat or the repo):
    PAY_TO_ADDRESS        receiving wallet (defaults to Hunter's MetaMask
                          payTo on file; set explicitly to override)
    CDP_API_KEY_ID        CDP API key id
    CDP_API_KEY_SECRET    EC PEM or base64 Ed25519 secret
    FACILITATOR_URL       https://facilitator.payai.network (default; no API key
                          for ordinary exact payments. Coinbase CDP also
                          supported: set its URL + CDP_API_KEY_ID/SECRET)
    X402_NETWORK          eip155:8453 (Base) or eip155:84532 (Base Sepolia)
    PRICE_ATOMIC          500000 = $0.50 USDC (confirmed price)
    DB_PATH               point at a Render persistent disk if you have one;
                          the default file is wiped on redeploy (the on-chain
                          EIP-3009 nonce still prevents a second settlement)
    X402_SIDECAR_TOKEN    shared secret for POST /settle (proxy -> sidecar);
                          >= 32 chars, secret storage only, never in repo/chat
    SIDECAR_LIVE_ENABLED  only exact "true" enables /settle live settlement;
                          anything else = 503 live_disabled, $0 moves
    SIDECAR_DB_PATH       sidecar attempt store (default sidecar_attempts.db;
                          ephemeral on Render without a persistent disk)
Delete FACILITATOR_BEARER_TOKEN if it was set; it is not used.
requirements.txt must include: fastapi, uvicorn, httpx, pydantic, cryptography
"""

import asyncio
import base64
import hashlib
import json
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import List
from urllib.parse import urlparse

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

# --- CONFIG (Set these in Render -> Environment) ---
PAY_TO = os.getenv(
    "PAY_TO_ADDRESS", "0xFc005cd87526Cf0EB058F64eCB4E8c37E7c10e55"
).strip()  # Hunter's MetaMask receiving wallet; env overrides
NETWORK = os.getenv("X402_NETWORK", "eip155:8453").strip()
_KNOWN_USDC = {
    "eip155:8453": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",   # Base
    "eip155:84532": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",  # Base Sepolia
}
USDC_ASSET = os.getenv("USDC_ASSET", _KNOWN_USDC.get(NETWORK, "")).strip()
PRICE_ATOMIC = os.getenv("PRICE_ATOMIC", "500000").strip()  # 500000 = $0.50
FACILITATOR_URL = os.getenv(
    "FACILITATOR_URL", "https://facilitator.payai.network"
).strip().rstrip("/")
CDP_API_KEY_ID = os.getenv("CDP_API_KEY_ID", "").strip()
CDP_API_KEY_SECRET = os.getenv("CDP_API_KEY_SECRET", "").strip()
DB_PATH = os.getenv("DB_PATH", "x402_ledger.db")

_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_ZERO_ADDRESS = "0x" + "0" * 40


def config_error() -> str | None:
    """None if the paid route may run; otherwise why it must stay closed."""
    if not _ADDRESS_RE.match(PAY_TO) or PAY_TO.lower() == _ZERO_ADDRESS:
        return "pay_to_address_invalid"
    if NETWORK not in _KNOWN_USDC:
        return "network_unsupported"
    if USDC_ASSET.lower() != _KNOWN_USDC[NETWORK].lower():
        return "usdc_asset_network_mismatch"
    if not PRICE_ATOMIC.isdigit() or int(PRICE_ATOMIC) <= 0:
        return "price_atomic_invalid"
    if not FACILITATOR_URL.startswith("https://"):
        return "facilitator_url_invalid"
    return None


app = FastAPI(title="Deterministic Double-Entry Verifier (x402)", version="1.2.0")
app.add_middleware(
    CORSMiddleware, allow_origins=["*"], allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "PAYMENT-SIGNATURE"],
    expose_headers=["PAYMENT-RESPONSE"])


# --- FAIL-CLOSED SQLITE IDEMPOTENCY & AUDIT STORE ---
def _connect() -> sqlite3.Connection:
    parent = os.path.dirname(os.path.abspath(DB_PATH))
    os.makedirs(parent, exist_ok=True)
    return sqlite3.connect(DB_PATH, timeout=10.0)


def init_db() -> None:
    with _connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS settled_requests (
                payment_hash TEXT PRIMARY KEY,
                tx_hash TEXT,
                payer TEXT,
                amount_atomic TEXT NOT NULL,
                response_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                request_hash TEXT,
                settlement_json TEXT
            )
            """
        )
        # Migrate a DB created by the earlier version.
        cols = {row[1] for row in conn.execute("PRAGMA table_info(settled_requests)")}
        for col in ("request_hash", "settlement_json"):
            if col not in cols:
                conn.execute(f"ALTER TABLE settled_requests ADD COLUMN {col} TEXT")


init_db()
_paid_lock = asyncio.Lock()  # serialize verify+settle+persist (single instance)


# --- SIDECAR SETTLE (POST /settle, token-gated, live-off unless opted in) ---
# The Next.js proxy forwards a payer's x402 v2 PAYMENT-SIGNATURE here; this
# service validates exact terms, binds proof to one audit, then runs
# facilitator verify -> settle. Fail-closed: any config problem leaves
# /settle at 503 sidecar_misconfigured and never affects /v1/verify-ledger.
def _build_sidecar():
    if config_error() is not None:
        raise ValueError("main config invalid")
    if "cdp.coinbase.com" in FACILITATOR_URL:
        # Sidecar client sends no CDP JWTs; refuse rather than fail per-call.
        raise ValueError("sidecar requires a no-key facilitator (PayAI)")
    from sidecar_settle import HttpFacilitator, SidecarConfig, SidecarSettleService
    cfg = SidecarConfig(
        token=os.getenv("X402_SIDECAR_TOKEN", ""),
        pay_to=PAY_TO,
        amount_atomic=PRICE_ATOMIC,
        asset=USDC_ASSET,
        network=NETWORK,
        live_enabled=os.getenv("SIDECAR_LIVE_ENABLED") == "true",
        db_path=os.getenv("SIDECAR_DB_PATH", "sidecar_attempts.db"),
    )
    facilitator = HttpFacilitator(FACILITATOR_URL)
    return SidecarSettleService(cfg, facilitator.verify, facilitator.settle)


try:
    _sidecar = _build_sidecar()
    _sidecar_error = None
except Exception as _exc:  # never crash the paid verifier over the sidecar
    _sidecar = None
    _sidecar_error = type(_exc).__name__


class EntryLine(BaseModel):
    account: str = Field(..., min_length=1, max_length=64)
    side: str = Field(..., pattern="^(debit|credit)$")
    amount: str = Field(..., description="Exact decimal string, e.g. '125.50'")


class VerifyRequest(BaseModel):
    batch_id: str = Field(..., min_length=1, max_length=128)
    currency: str = Field(default="USD", min_length=3, max_length=10)
    entries: List[EntryLine] = Field(..., min_length=2)


def build_payment_requirements(resource_url: str) -> dict:
    return {
        "x402Version": 2,
        "error": "Payment Required",
        "resource": {
            "url": resource_url,
            "description": (
                "Pay-per-call accounting verification: submit a journal batch, "
                "receive a deterministic trial-balance audit proof "
                f"(${int(PRICE_ATOMIC) / 1_000_000:.2f} USDC per verified batch)"
            ),
            "mimeType": "application/json",
            "serviceName": "LedgerProof x402 Verifier",
            "tags": ["accounting", "audit", "ledger", "trial-balance", "x402"],
        },
        "accepts": [
            {
                "scheme": "exact",
                "network": NETWORK,
                "amount": PRICE_ATOMIC,
                "asset": USDC_ASSET,
                "payTo": PAY_TO,
                "maxTimeoutSeconds": 60,
                "extra": {"name": "USD Coin", "version": "2"},
            }
        ],
        # Bazaar discovery declaration: facilitators catalog this endpoint
        # from the first settled payment whose payload echoes `resource`
        # and `extensions` from this challenge. `info` is example data;
        # `schema` is the JSON Schema that validates `info`.
        "extensions": {
            "bazaar": {
                "info": {
                    "input": {
                        "type": "http",
                        "method": "POST",
                        "bodyType": "json",
                        "body": {
                            "batch_id": "2026-12-26-journal-001",
                            "currency": "USD",
                            "entries": [
                                {"account": "cash", "side": "debit",
                                 "amount": "125.50"},
                                {"account": "revenue", "side": "credit",
                                 "amount": "125.50"},
                            ],
                        },
                    },
                    "output": {
                        "type": "json",
                        "example": {
                            "batch_id": "2026-12-26-journal-001",
                            "currency": "USD",
                            "is_balanced": True,
                            "total_debit": "125.50",
                            "total_credit": "125.50",
                            "delta": "0.00",
                            "audit_sha256": "<sha256 of canonical batch>",
                            "verified_at": "2026-12-26T00:00:00+00:00",
                        },
                    },
                },
                "schema": {
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "required": ["input"],
                    "properties": {
                        "input": {
                            "type": "object",
                            "required": ["type", "method", "bodyType", "body"],
                            "properties": {
                                "type": {"type": "string", "const": "http"},
                                "method": {"type": "string", "const": "POST"},
                                "bodyType": {"type": "string", "const": "json"},
                                "body": {
                                    "type": "object",
                                    "required": ["batch_id", "entries"],
                                    "properties": {
                                        "batch_id": {"type": "string"},
                                        "currency": {"type": "string"},
                                        "entries": {
                                            "type": "array",
                                            "minItems": 2,
                                            "items": {
                                                "type": "object",
                                                "required": ["account", "side",
                                                             "amount"],
                                                "properties": {
                                                    "account": {"type": "string"},
                                                    "side": {
                                                        "type": "string",
                                                        "enum": ["debit",
                                                                 "credit"],
                                                    },
                                                    "amount": {"type": "string"},
                                                },
                                            },
                                        },
                                    },
                                },
                            },
                        },
                        "output": {
                            "type": "object",
                            "required": ["type"],
                            "properties": {
                                "type": {"type": "string"},
                                "example": {"type": "object"},
                            },
                        },
                    },
                },
            }
        },
    }


def evaluate_ledger(req: VerifyRequest) -> dict:
    total_debit = Decimal("0")
    total_credit = Decimal("0")
    normalized = []

    for idx, line in enumerate(req.entries):
        try:
            amt = Decimal(line.amount)
        except InvalidOperation:
            raise HTTPException(status_code=400, detail=f"Invalid decimal at index {idx}")
        if not amt.is_finite() or amt <= 0 or amt > Decimal("1000000000000000"):
            raise HTTPException(status_code=400, detail=f"Non-positive amount at index {idx}")

        if line.side == "debit":
            total_debit += amt
        else:
            total_credit += amt

        normalized.append({"account": line.account, "side": line.side, "amount": str(amt)})

    delta = total_debit - total_credit
    is_balanced = delta == Decimal("0")

    canonical = json.dumps(
        {
            "batch_id": req.batch_id,
            "currency": req.currency,
            "entries": normalized,
            "is_balanced": is_balanced,
            "delta": str(delta),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    audit_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    return {
        "batch_id": req.batch_id,
        "currency": req.currency,
        "is_balanced": is_balanced,
        "total_debit": str(total_debit),
        "total_credit": str(total_credit),
        "delta": str(delta),
        "audit_sha256": audit_hash,
        "verified_at": datetime.now(timezone.utc).isoformat(),
    }


# --- CDP FACILITATOR AUTH (per-request JWT; no static bearer token) ---
class FacilitatorError(Exception):
    def __init__(self, status_code: int, code: str, details: str = ""):
        super().__init__(code)
        self.status_code = status_code
        self.code = code
        self.details = details


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _cdp_jwt(method: str, host: str, path: str) -> str:
    """Mint one JWT bound to exactly this method/host/path (exp = nbf + 120)."""
    if not CDP_API_KEY_ID or not CDP_API_KEY_SECRET:
        raise FacilitatorError(503, "facilitator_auth_unavailable",
                               "CDP credentials are not configured")
    secret = CDP_API_KEY_SECRET
    if "BEGIN" in secret:  # EC PEM -> ES256
        try:
            key = serialization.load_pem_private_key(
                secret.replace("\\n", "\n").encode(), password=None)
        except Exception:
            raise FacilitatorError(503, "facilitator_auth_unavailable",
                                   "CDP secret is not a usable EC PEM key") from None
        if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(
            key.curve, ec.SECP256R1
        ):
            raise FacilitatorError(503, "facilitator_auth_unavailable",
                                   "CDP EC secret must be a P-256 key")
        alg = "ES256"
    else:  # base64 Ed25519 secret: 64 bytes = 32-byte seed || public key
        try:
            raw = base64.b64decode(secret, validate=True)
        except Exception:
            raw = b""
        if len(raw) not in (32, 64):
            raise FacilitatorError(
                503, "facilitator_auth_unavailable",
                "CDP secret is neither EC PEM nor base64 Ed25519") from None
        key = ed25519.Ed25519PrivateKey.from_private_bytes(raw[:32])
        alg = "EdDSA"
    now = int(time.time())
    uri = f"{method} {host}{path}"
    header = {"alg": alg, "kid": CDP_API_KEY_ID, "typ": "JWT",
              "nonce": secrets.token_hex(16)}
    # Both claim spellings appear in working CDP clients (legacy `uri`
    # string, current SDK `uris` array); send both, bound to this request.
    payload = {"sub": CDP_API_KEY_ID, "iss": "cdp", "aud": ["cdp_service"],
               "nbf": now, "exp": now + 120, "uri": uri, "uris": [uri]}
    unsigned = ".".join(
        _b64url(json.dumps(part, separators=(",", ":")).encode())
        for part in (header, payload)
    )
    if alg == "ES256":
        der = key.sign(unsigned.encode(), ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")  # raw r||s
    else:
        signature = key.sign(unsigned.encode())  # Ed25519 raw 64 bytes
    return f"{unsigned}.{_b64url(signature)}"


def _facilitator_headers(method: str, url: str) -> dict:
    parsed = urlparse(url)
    headers = {"Content-Type": "application/json"}
    host = parsed.hostname or ""
    if host == "api.cdp.coinbase.com" or host.endswith(".coinbase.com"):
        headers["Authorization"] = "Bearer " + _cdp_jwt(method, host, parsed.path)
    return headers


def _json_body(res: httpx.Response) -> dict:
    try:
        body = res.json()
    except Exception:
        return {}
    return body if isinstance(body, dict) else {}


async def facilitator_verify_and_settle(facilitator_body: dict,
                                        transport=None) -> dict:
    """Verify, then settle. Returns the settlement with a real tx hash.

    Raises FacilitatorError for every non-settled outcome; the caller must
    not return paid work or record a settlement on any exception.
    """
    verify_url = f"{FACILITATOR_URL}/verify"
    settle_url = f"{FACILITATOR_URL}/settle"
    # Validate CDP auth before any network call: a missing-credential deploy
    # fails cleanly with $0 moved.
    verify_headers = _facilitator_headers("POST", verify_url)

    async with httpx.AsyncClient(timeout=20.0, transport=transport) as client:
        try:
            verify_res = await client.post(
                verify_url, json=facilitator_body, headers=verify_headers)
        except httpx.HTTPError:
            raise FacilitatorError(
                503, "verification_unavailable",
                "facilitator unreachable; no settlement attempted") from None
        verify_body = _json_body(verify_res)
        if verify_res.status_code == 429 or verify_res.status_code >= 500:
            raise FacilitatorError(
                503, "facilitator_unavailable",
                "facilitator rate-limited or unavailable; no settlement attempted, retry later")
        if verify_res.status_code in (401, 403):
            raise FacilitatorError(502, "facilitator_auth_failed",
                                   "facilitator rejected server credentials")
        if verify_res.status_code != 200 or verify_body.get("isValid") is not True:
            raise FacilitatorError(
                402, "payment_verification_failed",
                str(verify_body.get("invalidReason") or "invalid payment"))

        # Fresh JWT: the uri claim for /settle differs from /verify.
        settle_headers = _facilitator_headers("POST", settle_url)
        try:
            settle_res = await client.post(
                settle_url, json=facilitator_body, headers=settle_headers)
        except httpx.HTTPError:
            # Ambiguous: settlement may already be on-chain. Freeze and
            # reconcile; a blind retry could settle twice.
            raise FacilitatorError(
                503, "settlement_unknown_reconciliation_required",
                "settle outcome unknown; do not retry, reconcile first") from None
        settlement = _json_body(settle_res)
        if settle_res.status_code == 429 or settle_res.status_code >= 500:
            # Ambiguous after verify passed: freeze, reconcile, never blind-retry.
            raise FacilitatorError(
                503, "settlement_unknown_reconciliation_required",
                "facilitator rate-limited or unavailable during settle; reconcile first")
        if settle_res.status_code in (401, 403):
            raise FacilitatorError(502, "facilitator_auth_failed",
                                   "facilitator rejected server credentials")
        if settle_res.status_code != 200 or settlement.get("success") is not True:
            raise FacilitatorError(
                402, "settlement_failed",
                str(settlement.get("errorReason") or "settlement rejected"))

    tx_hash = settlement.get("transaction")
    if not isinstance(tx_hash, str) or not re.fullmatch(r"0x[0-9a-fA-F]{64}", tx_hash):
        raise FacilitatorError(
            502, "settlement_unconfirmed",
            "facilitator reported success without a transaction hash")
    requirements = facilitator_body.get("paymentRequirements") or {}
    if settlement.get("amount") and requirements.get("amount") and \
            str(settlement["amount"]) != str(requirements["amount"]):
        raise FacilitatorError(502, "settlement_unconfirmed",
                               "settled amount does not match requirements")
    if settlement.get("network") and requirements.get("network") and \
            str(settlement["network"]) != str(requirements["network"]):
        raise FacilitatorError(502, "settlement_unconfirmed",
                               "settled network does not match requirements")
    return settlement


def _decode_payment_signature(header_value: str) -> dict:
    padded = header_value.strip()
    padded += "=" * (-len(padded) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
        payload = json.loads(decoded.decode("utf-8"))
    except Exception:
        raise HTTPException(status_code=400, detail="Malformed PAYMENT-SIGNATURE header")
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Malformed PAYMENT-SIGNATURE header")
    return payload


def _accepted_matches(payment_payload: dict, requirement: dict) -> bool:
    """If the payer echoes what they accepted, it must be exactly our offer."""
    accepted = payment_payload.get("accepted")
    if accepted is None:
        return True  # facilitator still checks against our requirements
    if not isinstance(accepted, dict):
        return False
    for field in ("scheme", "network", "amount"):
        if str(accepted.get(field)) != str(requirement.get(field)):
            return False
    for field in ("asset", "payTo"):
        if str(accepted.get(field, "")).lower() != str(requirement.get(field, "")).lower():
            return False
    return True


@app.get("/")
def service_info(request: Request):
    """Machine-readable service descriptor for agents and catalogs."""
    base = str(request.base_url).rstrip("/")
    return {
        "service": "LedgerProof x402 Verifier",
        "description": (
            "Pay-per-call accounting verification API gated by x402 v2 "
            "stablecoin payments on Base Mainnet. No API keys, accounts, or "
            "subscriptions: submit a journal batch, get a machine-readable "
            "payment challenge if unpaid, pay in USDC via a facilitator, "
            "receive a deterministic trial-balance audit proof."
        ),
        "price": {
            "amount_atomic": PRICE_ATOMIC,
            "amount_usdc": f"{int(PRICE_ATOMIC) / 1_000_000:.2f}",
            "asset": USDC_ASSET,
            "network": NETWORK,
            "payTo": PAY_TO,
            "scheme": "exact",
            "protocol": "x402 v2",
        },
        "endpoints": {
            "health": f"{base}/health",
            "verify_ledger": f"{base}/v1/verify-ledger",
            "docs": f"{base}/docs",
        },
        "paid_endpoint": {
            "method": "POST",
            "path": "/v1/verify-ledger",
            "payment_header": "PAYMENT-SIGNATURE",
            "receipt_header": "PAYMENT-RESPONSE",
            "input_example": {
                "batch_id": "2026-12-26-journal-001",
                "currency": "USD",
                "entries": [
                    {"account": "cash", "side": "debit", "amount": "125.50"},
                    {"account": "revenue", "side": "credit", "amount": "125.50"},
                ],
            },
            "output_fields": [
                "batch_id", "currency", "is_balanced", "total_debit",
                "total_credit", "delta", "audit_sha256", "verified_at",
            ],
        },
        "config_error": config_error(),
        "facilitator_host": urlparse(FACILITATOR_URL).hostname,
        "facilitator_configured": FACILITATOR_URL.startswith("https://"),
        "cdp_credentials_configured": bool(CDP_API_KEY_ID and CDP_API_KEY_SECRET),
    }


@app.get("/ready")
async def ready():
    """Read-only readiness: config + facilitator advertises exact/Base.
    No payment is attempted; $0 moves."""
    err = config_error()
    checks = {"config_ok": err is None, "facilitator_host": urlparse(FACILITATOR_URL).hostname,
              "facilitator_supports_exact_base": False, "bazaar_extension": False}
    if err is None:
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                res = await client.get(f"{FACILITATOR_URL}/supported")
            body = _json_body(res)
            kinds = body.get("kinds") or []
            checks["facilitator_supports_exact_base"] = any(
                isinstance(k, dict) and k.get("scheme") == "exact"
                and k.get("network") == NETWORK for k in kinds)
            checks["bazaar_extension"] = "bazaar" in (body.get("extensions") or [])
        except Exception:
            checks["facilitator_error"] = "unreachable"
    checks["ready"] = bool(checks["config_ok"] and checks["facilitator_supports_exact_base"])
    return checks


@app.get("/v1/receipts/{tx_hash}")
def receipt_lookup(tx_hash: str):
    """Public receipt evidence by transaction hash (on-chain data is public).
    404 until a settlement with that hash is recorded by this instance."""
    if not re.fullmatch(r"0x[0-9a-fA-F]{64}", tx_hash):
        raise HTTPException(status_code=400, detail="tx_hash must be 0x + 64 hex")
    with _connect() as conn:
        row = conn.execute(
            "SELECT tx_hash, payer, amount_atomic, created_at, settlement_json "
            "FROM settled_requests WHERE lower(tx_hash) = lower(?)",
            (tx_hash,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="no settlement recorded for tx_hash")
    return {"tx_hash": row[0], "payer": row[1], "amount_atomic": row[2],
            "network": NETWORK, "recorded_at": row[3],
            "basescan": f"https://basescan.org/tx/{row[0]}",
            "settlement": json.loads(row[4]) if row[4] else None}


PAY_PAGE_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LedgerProof — one $0.50 test payment</title>
<style>
body{font-family:-apple-system,system-ui,sans-serif;margin:0;padding:24px;background:#0b0f14;color:#e8eef4}
h1{font-size:22px} p{line-height:1.5;color:#b9c6d2} code{word-break:break-all;color:#9fd3ff}
button{width:100%;padding:18px;font-size:18px;font-weight:700;border:0;border-radius:14px;background:#2f7cf6;color:#fff}
button:disabled{background:#3a4654;color:#93a3b3}
#log{white-space:pre-wrap;word-break:break-word;background:#121a23;border:1px solid #243140;border-radius:14px;padding:16px;margin-top:18px;font-size:14px;line-height:1.55}
.warn{color:#ffd27d}.ok{color:#7ee2a0}.err{color:#ff9a9a}
</style></head><body>
<h1>One $0.50 test payment</h1>
<p>Open this page inside your wallet app's browser (MetaMask), with your <b>funded buyer wallet</b> selected — not the receiving wallet. It pays exactly <b>0.50 USDC on Base</b> to<br><code>0xFc005cd87526Cf0EB058F64eCB4E8c37E7c10e55</code><br>for one LedgerProof verification call. Your key never leaves your phone; you approve the signature in your wallet.</p>
<p class="warn">Tap once only. If anything errors or times out, do not tap again — screenshot the result box and send it to Remy to reconcile first.</p>
<button id="go">Connect wallet &amp; pay $0.50</button>
<div id="log">Ready.</div>
<script>
const EXPECTED={scheme:"exact",network:"eip155:8453",amount:"500000",
 asset:"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
 payTo:"0xFc005cd87526Cf0EB058F64eCB4E8c37E7c10e55"};
const BODY={batch_id:"seed-phone-"+Math.floor(Date.now()/1000),currency:"USD",
 entries:[{account:"cash",side:"debit",amount:"0.50"},
          {account:"revenue",side:"credit",amount:"0.50"}]};
const logEl=document.getElementById("log"),btn=document.getElementById("go");
function log(m,cls){logEl.innerHTML+=(cls?'\\n<span class="'+cls+'">'+m+"</span>":"\\n"+m);}
function fail(m){log("STOP: "+m,"err");log("Nothing more was sent. Do not tap again; send this screen to Remy.");}
btn.onclick=async()=>{
 btn.disabled=true; logEl.textContent="Starting…";
 try{
  if(!window.ethereum){fail("No wallet found. Open this page inside the MetaMask app browser.");return;}
  const accts=await ethereum.request({method:"eth_requestAccounts"});
  const from=accts[0]; log("Buyer wallet: "+from);
  if(from.toLowerCase()===EXPECTED.payTo.toLowerCase()){fail("This is the receiving wallet. Switch to your funded buyer wallet, reload, and try once.");btn.disabled=false;return;}
  try{await ethereum.request({method:"wallet_switchEthereumChain",params:[{chainId:"0x2105"}]});}
  catch(e){fail("Could not switch to Base network: "+(e.message||e));btn.disabled=false;return;}
  // balance check
  const data="0x70a08231"+from.slice(2).toLowerCase().padStart(64,"0");
  const balHex=await ethereum.request({method:"eth_call",params:[{to:EXPECTED.asset,data:data},"latest"]});
  const bal=BigInt(balHex); log("Buyer USDC balance: "+(Number(bal)/1e6).toFixed(6));
  if(bal<500000n){fail("Buyer needs at least 0.50 USDC on Base.");btn.disabled=false;return;}
  // get 402 challenge
  const r1=await fetch("/v1/verify-ledger",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(BODY)});
  const offer=await r1.json();
  if(r1.status!==402){fail("Expected 402 challenge, got "+r1.status+": "+JSON.stringify(offer).slice(0,300));return;}
  const acc=offer.accepts[0];
  for(const k of Object.keys(EXPECTED)){
    const got=acc[k]||"",ok=(k==="asset"||k==="payTo")?got.toLowerCase()===EXPECTED[k].toLowerCase():got===EXPECTED[k];
    if(!ok){fail("Challenge "+k+"="+got+", expected "+EXPECTED[k]+". $0 moved.");return;}
  }
  log("Challenge OK: $0.50 USDC on Base to "+acc.payTo+" | bazaar: "+!!(offer.extensions&&offer.extensions.bazaar),"ok");
  const now=Math.floor(Date.now()/1000);
  const nonce="0x"+[...crypto.getRandomValues(new Uint8Array(32))].map(b=>b.toString(16).padStart(2,"0")).join("");
  const auth={from:from,to:acc.payTo,value:"500000",validAfter:String(now-60),validBefore:String(now+300),nonce:nonce};
  const typed={types:{EIP712Domain:[{name:"name",type:"string"},{name:"version",type:"string"},{name:"chainId",type:"uint256"},{name:"verifyingContract",type:"address"}],
    TransferWithAuthorization:[{name:"from",type:"address"},{name:"to",type:"address"},{name:"value",type:"uint256"},{name:"validAfter",type:"uint256"},{name:"validBefore",type:"uint256"},{name:"nonce",type:"bytes32"}]},
    primaryType:"TransferWithAuthorization",
    domain:{name:acc.extra.name,version:acc.extra.version,chainId:8453,verifyingContract:EXPECTED.asset},
    message:auth};
  log("Approve the signature in your wallet…");
  const sig=await ethereum.request({method:"eth_signTypedData_v4",params:[from,JSON.stringify(typed)]});
  const payload={x402Version:2,resource:offer.resource,accepted:acc,extensions:offer.extensions||{},
    payload:{signature:sig,authorization:auth}};
  log("Signed. Sending paid call (one attempt only)…");
  let r2;
  try{
    r2=await fetch("/v1/verify-ledger",{method:"POST",
      headers:{"Content-Type":"application/json","PAYMENT-SIGNATURE":btoa(JSON.stringify(payload))},
      body:JSON.stringify(BODY)});
  }catch(e){fail("Network error after signing — settlement is UNCERTAIN, not failed. "+(e.message||e));return;}
  const text=await r2.text();
  log("Paid call HTTP "+r2.status+": "+text.slice(0,600), r2.status===200?"ok":"err");
  const pr=r2.headers.get("PAYMENT-RESPONSE")||r2.headers.get("payment-response");
  if(pr){try{const receipt=JSON.parse(atob(pr));log("Receipt: "+JSON.stringify(receipt,null,2),"ok");
    const tx=receipt.transaction||receipt.txHash;
    if(tx)log("Tx: https://basescan.org/tx/"+tx,"ok");}catch(e){log("Receipt header present but unparsable: "+pr);}}
  if(r2.status===200)log("SUCCESS — screenshot this and send it to Remy.","ok");
  else log("Not settled as far as this response shows. Do NOT tap again; send this screen to Remy.","warn");
 }catch(e){fail((e&&e.message)||String(e));}
};
</script></body></html>"""



@app.get("/pay", response_class=HTMLResponse)
def pay_page():
    return PAY_PAGE_HTML

@app.get("/health")
def health():
    err = config_error()
    return {
        "status": "ok" if err is None else "degraded",
        "config_error": err,
        "network": NETWORK,
        "price_atomic_usdc": PRICE_ATOMIC,
        "pay_to_configured": _ADDRESS_RE.match(PAY_TO) is not None,
        "facilitator_host": urlparse(FACILITATOR_URL).hostname,
        "facilitator_configured": FACILITATOR_URL.startswith("https://"),
        "cdp_credentials_configured": bool(CDP_API_KEY_ID and CDP_API_KEY_SECRET),
        "sidecar_settle_configured": _sidecar is not None,
        "sidecar_live_enabled": bool(_sidecar and _sidecar.config.live_enabled),
    }


@app.post("/settle")
async def sidecar_settle(request: Request):
    """Token-gated sidecar settle for the Next.js proxy. Not a public
    payment endpoint: without x-sidecar-token it is 401, and with live
    settlement disabled it is 503 live_disabled ($0 moves)."""
    if _sidecar is None:
        return JSONResponse(status_code=503, content={
            "error": "sidecar_misconfigured", "settlement_unknown": False})
    status, body = await run_in_threadpool(
        _sidecar.handle_settle, dict(request.headers), await request.body())
    return JSONResponse(status_code=status, content=body)


@app.get("/settle/{idempotency_key}")
async def sidecar_reconcile(idempotency_key: str, request: Request):
    """Read-only reconciliation for a frozen sidecar attempt."""
    if _sidecar is None:
        return JSONResponse(status_code=503, content={
            "error": "sidecar_misconfigured", "settlement_unknown": False})
    status, body = await run_in_threadpool(
        _sidecar.handle_reconcile, dict(request.headers), idempotency_key)
    return JSONResponse(status_code=status, content=body)


@app.post("/v1/verify-ledger")
async def verify_ledger(
    payload: VerifyRequest,
    request: Request,
    payment_signature: str | None = Header(default=None, alias="PAYMENT-SIGNATURE"),
):
    err = config_error()
    if err is not None:
        return JSONResponse(status_code=503,
                            content={"error": "server_misconfigured", "details": err})

    resource_url = str(request.url)
    requirements = build_payment_requirements(resource_url)

    # 1. No payment header -> x402 v2 HTTP 402 offer
    if not payment_signature:
        encoded_req = base64.b64encode(json.dumps(requirements).encode("utf-8")).decode("utf-8")
        return JSONResponse(
            status_code=402,
            content=requirements,
            headers={"PAYMENT-REQUIRED": encoded_req},
        )

    # 2. Validate input BEFORE settling (never charge for bad JSON math)
    result = evaluate_ledger(payload)
    request_hash = hashlib.sha256(
        payload.model_dump_json().encode("utf-8")).hexdigest()
    pay_hash = hashlib.sha256(payment_signature.encode("utf-8")).hexdigest()

    async with _paid_lock:
        # 3. Idempotency, bound to this exact request body
        with _connect() as conn:
            row = conn.execute(
                "SELECT response_json, request_hash, settlement_json "
                "FROM settled_requests WHERE payment_hash = ?",
                (pay_hash,),
            ).fetchone()
        if row:
            if row[1] is not None and row[1] != request_hash:
                return JSONResponse(
                    status_code=409,
                    content={"error": "payment_already_used_for_different_request"},
                )
            headers = {"X-Idempotent-Replay": "true"}
            if row[2]:
                headers["PAYMENT-RESPONSE"] = base64.b64encode(
                    row[2].encode("utf-8")).decode("utf-8")
            return JSONResponse(status_code=200, content=json.loads(row[0]),
                                headers=headers)

        # 4. Decode the signed payment and verify + settle via facilitator.
        #    Requirements are server-built; the payer cannot set the price.
        payment_payload = _decode_payment_signature(payment_signature)
        requirement = requirements["accepts"][0]
        if not _accepted_matches(payment_payload, requirement):
            return JSONResponse(
                status_code=402,
                content={"error": "payment_verification_failed",
                         "details": "accepted requirements do not match offer"},
            )
        facilitator_body = {
            "x402Version": 2,
            "paymentPayload": payment_payload,
            "paymentRequirements": requirement,
        }
        try:
            settlement = await facilitator_verify_and_settle(facilitator_body)
        except FacilitatorError as exc:
            return JSONResponse(status_code=exc.status_code,
                                content={"error": exc.code, "details": exc.details})

        # 5. Persist settled state before returning the paid result.
        try:
            with _connect() as conn:
                conn.execute(
                    """
                    INSERT INTO settled_requests
                        (payment_hash, tx_hash, payer, amount_atomic,
                         response_json, created_at, request_hash, settlement_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(payment_hash) DO NOTHING
                    """,
                    (
                        pay_hash,
                        settlement.get("transaction", ""),
                        settlement.get("payer", ""),
                        PRICE_ATOMIC,
                        json.dumps(result),
                        datetime.now(timezone.utc).isoformat(),
                        request_hash,
                        json.dumps(settlement),
                    ),
                )
        except sqlite3.Error:
            # Money settled but the record failed: surface the tx hash for
            # reconciliation instead of pretending nothing happened.
            return JSONResponse(
                status_code=503,
                content={"error": "settlement_record_failed",
                         "details": "settled on-chain; reconcile by tx hash",
                         "transaction": settlement.get("transaction", "")},
            )

    receipt_b64 = base64.b64encode(json.dumps(settlement).encode("utf-8")).decode("utf-8")
    return JSONResponse(
        status_code=200,
        content=result,
        headers={"PAYMENT-RESPONSE": receipt_b64},
    )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "8000")))
