import base64
import hashlib
import json
import os
import sqlite3
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import List

import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

# --- CONFIG (Set these in Render -> Environment) ---
PAY_TO = os.getenv("PAY_TO_ADDRESS", "0xYourCommercialBaseWalletAddressHere")
NETWORK = os.getenv("X402_NETWORK", "eip155:8453")  # eip155:8453 (Base Mainnet) or eip155:84532 (Base Sepolia)
USDC_ASSET = os.getenv(
    "USDC_ASSET",
    "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",  # Base Mainnet USDC
)
PRICE_ATOMIC = os.getenv("PRICE_ATOMIC", "50000")  # 50000 = $0.05 USDC (6 decimals)
FACILITATOR_URL = os.getenv("FACILITATOR_URL", "https://api.cdp.coinbase.com/platform/v2/x402")
DB_PATH = os.getenv("DB_PATH", "x402_ledger.db")

app = FastAPI(title="Deterministic Double-Entry Verifier (x402)", version="1.0.0")


# --- FAIL-CLOSED SQLITE IDEMPOTENCY & AUDIT STORE ---
def init_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS settled_requests (
                payment_hash TEXT PRIMARY KEY,
                tx_hash TEXT,
                payer TEXT,
                amount_atomic TEXT NOT NULL,
                response_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )


init_db()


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
            "description": "Deterministic double-entry trial balance & SHA-256 audit proof ($0.05 USDC)",
            "mimeType": "application/json",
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
        if amt <= 0:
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


@app.get("/health")
def health():
    return {"status": "ok", "network": NETWORK, "price_atomic_usdc": PRICE_ATOMIC}


@app.post("/v1/verify-ledger")
async def verify_ledger(
    payload: VerifyRequest,
    request: Request,
    payment_signature: str | None = Header(default=None, alias="PAYMENT-SIGNATURE"),
):
    resource_url = str(request.url)
    requirements = build_payment_requirements(resource_url)

    # 1. No payment header -> Return x402 v2 HTTP 402 offer
    if not payment_signature:
        encoded_req = base64.b64encode(json.dumps(requirements).encode("utf-8")).decode("utf-8")
        return JSONResponse(
            status_code=402,
            content=requirements,
            headers={"PAYMENT-REQUIRED": encoded_req},
        )

    # 2. Idempotency check (prevent double-charging or replay)
    pay_hash = hashlib.sha256(payment_signature.encode("utf-8")).hexdigest()
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute(
            "SELECT response_json FROM settled_requests WHERE payment_hash = ?",
            (pay_hash,),
        ).fetchone()
        if row:
            return JSONResponse(
                status_code=200,
                content=json.loads(row[0]),
                headers={"X-Idempotent-Replay": "true"},
            )

    # 3. Validate input BEFORE settling funds (never charge an agent for bad JSON math)
    result = evaluate_ledger(payload)

    # 4. Decode agent's signed payment payload & verify + settle via x402 facilitator
    try:
        payment_payload = json.loads(base64.b64decode(payment_signature).decode("utf-8"))
    except Exception:
        raise HTTPException(status_code=400, detail="Malformed PAYMENT-SIGNATURE header")

    facilitator_body = {
        "x402Version": 2,
        "paymentPayload": payment_payload,
        "paymentRequirements": requirements["accepts"][0],
    }

    async with httpx.AsyncClient(timeout=20.0) as client:
        verify_res = await client.post(f"{FACILITATOR_URL}/verify", json=facilitator_body)
        if verify_res.status_code != 200 or not verify_res.json().get("isValid"):
            return JSONResponse(
                status_code=402,
                content={"error": "Payment verification failed", "details": verify_res.text},
            )

        settle_res = await client.post(f"{FACILITATOR_URL}/settle", json=facilitator_body)
        if settle_res.status_code != 200 or not settle_res.json().get("success"):
            return JSONResponse(
                status_code=402,
                content={"error": "Settlement failed", "details": settle_res.text},
            )

        settlement = settle_res.json()

    # 5. Persist settled state & return 200 OK with PAYMENT-RESPONSE receipt
    receipt_b64 = base64.b64encode(json.dumps(settlement).encode("utf-8")).decode("utf-8")
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            INSERT INTO settled_requests (payment_hash, tx_hash, payer, amount_atomic, response_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                pay_hash,
                settlement.get("transaction", ""),
                settlement.get("payer", ""),
                PRICE_ATOMIC,
                json.dumps(result),
                datetime.now(timezone.utc).isoformat(),
            ),
        )

    return JSONResponse(
        status_code=200,
        content=result,
        headers={"PAYMENT-RESPONSE": receipt_b64},
    )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "8000")))
    FACILITATOR_BEARER_TOKEN = os.getenv("FACILITATOR_BEARER_TOKEN", "").strip()
        headers = {"Content-Type": "application/json"}
    if FACILITATOR_BEARER_TOKEN:
        headers["Authorization"] = f"Bearer {FACILITATOR_BEARER_TOKEN}"

    async with httpx.AsyncClient(timeout=20.0) as client:
        verify_res = await client.post(
            f"{FACILITATOR_URL}/verify", json=facilitator_body, headers=headers
        )
        if verify_res.status_code != 200 or not verify_res.json().get("isValid"):
            return JSONResponse(
                status_code=402,
                content={"error": "Payment verification failed", "details": verify_res.text},
            )

        settle_res = await client.post(
            f"{FACILITATOR_URL}/settle", json=facilitator_body, headers=headers
        )
        if settle_res.status_code != 200 or not settle_res.json().get("success"):
            return JSONResponse(
                status_code=402,
                content={"error": "Settlement failed", "details": settle_res.text},
            )

        settlement = settle_res.json()
