from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..database import get_db
from ..models.card import Card
from ..models.ledger import Withdrawal
from ..models.pack import Pack
from ..models.user import User, utcnow
from ..schemas.pack import FmvUpdateIn, InventoryCreateIn, PackCreateIn
from ..services import inventory as inventory_svc
from ..services import kyc as kyc_svc
from ..services import ledger as ledger_svc
from ..services import vault as vault_svc
from ..services.auth import require_admin
from ..services.errors import DomainError

router = APIRouter(prefix="/admin", tags=["admin"], dependencies=[Depends(require_admin)])


@router.post("/packs")
def create_pack(body: PackCreateIn, db: Session = Depends(get_db)):
    pack = Pack(name=body.name, price_cents=body.price_cents, active=True)
    db.add(pack)
    db.commit()
    return {"id": pack.id, "name": pack.name, "price_cents": pack.price_cents}


@router.post("/inventory")
def add_inventory(body: InventoryCreateIn, db: Session = Depends(get_db)):
    try:
        item = inventory_svc.add_inventory(db, **body.model_dump())
        db.commit()
    except DomainError as exc:
        db.rollback()
        raise HTTPException(exc.status_code, exc.message)
    return {"inventory_item_id": item.id, "card_id": item.card_id, "status": item.status}


@router.put("/cards/{card_id}/fmv")
def set_fmv(card_id: str, body: FmvUpdateIn, db: Session = Depends(get_db)):
    card = db.get(Card, card_id)
    if card is None:
        raise HTTPException(404, "card not found")
    card.fmv_cents = body.fmv_cents
    card.fmv_source = body.fmv_source
    card.fmv_updated_at = utcnow()
    db.commit()
    return {"card_id": card.id, "fmv_cents": card.fmv_cents, "fmv_source": card.fmv_source}


class KycSetIn(BaseModel):
    status: str = Field(pattern="^(unverified|pending|verified|rejected)$")
    provider: str = ""
    provider_ref: str = ""


@router.put("/users/{user_id}/kyc")
def set_kyc(user_id: str, body: KycSetIn, db: Session = Depends(get_db)):
    """Admin stand-in for a real KYC provider webhook. In production this must
    only ever be driven by the provider's signed callback, never by hand."""
    if db.get(User, user_id) is None:
        raise HTTPException(404, "user not found")
    rec = kyc_svc.get_or_create(db, user_id)
    rec.status = body.status
    rec.provider = body.provider
    rec.provider_ref = body.provider_ref
    rec.verified_at = utcnow() if body.status == "verified" else None
    db.commit()
    return {"user_id": user_id, "kyc_status": rec.status}


@router.get("/withdrawals")
def list_withdrawals(db: Session = Depends(get_db)):
    rows = db.scalars(select(Withdrawal).order_by(Withdrawal.created_at.desc()).limit(200))
    return [
        {"id": w.id, "user_id": w.user_id, "amount_cents": w.amount_cents,
         "status": w.status, "destination_label": w.destination_label}
        for w in rows
    ]


@router.post("/withdrawals/{withdrawal_id}/approve")
def approve_withdrawal(withdrawal_id: str, db: Session = Depends(get_db)):
    w = db.get(Withdrawal, withdrawal_id)
    if w is None:
        raise HTTPException(404, "withdrawal not found")
    if w.status != "pending_review":
        raise HTTPException(409, f"withdrawal is {w.status}, not pending_review")
    w.status = "approved_pending_payout"
    w.decided_at = utcnow()
    db.commit()
    return {"id": w.id, "status": w.status,
            "note": "Approved only. No payout rail is wired in; no money was sent."}


@router.post("/withdrawals/{withdrawal_id}/reject")
def reject_withdrawal(withdrawal_id: str, db: Session = Depends(get_db)):
    w = db.get(Withdrawal, withdrawal_id)
    if w is None:
        raise HTTPException(404, "withdrawal not found")
    if w.status != "pending_review":
        raise HTTPException(409, f"withdrawal is {w.status}, not pending_review")
    try:
        ledger_svc.post(
            db, user_id=w.user_id, kind="withdrawal_refund", amount_cents=w.amount_cents,
            idempotency_key=f"withdrawal:{w.id}:refund",
            ref_type="withdrawal", ref_id=w.id,
        )
    except DomainError as exc:
        db.rollback()
        raise HTTPException(exc.status_code, exc.message)
    w.status = "rejected_refunded"
    w.decided_at = utcnow()
    db.commit()
    return {"id": w.id, "status": w.status,
            "balance_after_cents": ledger_svc.balance_cents(db, w.user_id)}


@router.post("/vault/run-autosell")
def run_autosell(db: Session = Depends(get_db)):
    return vault_svc.run_autosell(db)
