from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..database import get_db
from ..models.ledger import LedgerEntry, Withdrawal
from ..models.user import User
from ..schemas.cash import (
    BalanceOut, DemoDepositIn, LedgerEntryOut, WithdrawalOut, WithdrawIn,
)
from ..services import kyc as kyc_svc
from ..services import ledger as ledger_svc
from ..services.auth import current_user
from ..services.errors import DomainError

router = APIRouter(prefix="/cash", tags=["cash"])


@router.get("/balance", response_model=BalanceOut)
def balance(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rec = kyc_svc.get_or_create(db, user.id)
    db.commit()
    return BalanceOut(
        balance_cents=ledger_svc.balance_cents(db, user.id),
        kyc_status=rec.status,
        withdrawals_enabled=settings.withdrawals_enabled,
        demo_mode=settings.demo_mode,
    )


@router.get("/ledger", response_model=list[LedgerEntryOut])
def ledger(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.scalars(
        select(LedgerEntry).where(LedgerEntry.user_id == user.id)
        .order_by(LedgerEntry.created_at.desc()).limit(200)
    )
    return [
        LedgerEntryOut(id=e.id, kind=e.kind, amount_cents=e.amount_cents,
                       balance_after_cents=e.balance_after_cents,
                       ref_type=e.ref_type, ref_id=e.ref_id,
                       created_at=e.created_at.isoformat())
        for e in rows
    ]


@router.post("/deposit/demo")
def demo_deposit(body: DemoDepositIn, user: User = Depends(current_user),
                 db: Session = Depends(get_db)):
    """Play-money credit for the local demo ONLY. There is deliberately no
    real deposit endpoint: wiring Stripe/PayPal is a separate, approved step
    with webhook signature verification and provider-side reconciliation."""
    if not settings.demo_mode:
        raise HTTPException(403, "demo deposits are disabled (DEMO_MODE is off)")
    try:
        entry, created = ledger_svc.post(
            db, user_id=user.id, kind="demo_deposit", amount_cents=body.amount_cents,
            idempotency_key=f"demo-deposit:{user.id}:{body.idempotency_key}",
        )
        db.commit()
    except DomainError as exc:
        db.rollback()
        raise HTTPException(exc.status_code, exc.message)
    return {"balance_after_cents": entry.balance_after_cents, "replayed": not created,
            "note": "Demo credit only -- no real money was deposited."}


@router.post("/withdrawals", response_model=WithdrawalOut)
def withdraw(body: WithdrawIn, user: User = Depends(current_user),
             db: Session = Depends(get_db)):
    if not settings.withdrawals_enabled and not settings.demo_mode:
        raise HTTPException(503, "withdrawals are not enabled; no hold was placed")
    existing = db.scalar(
        select(Withdrawal).where(Withdrawal.idempotency_key == body.idempotency_key)
    )
    if existing is not None:
        if existing.user_id != user.id or existing.amount_cents != body.amount_cents:
            raise HTTPException(409, "idempotency_key already used for a different withdrawal")
        return WithdrawalOut(
            id=existing.id, amount_cents=existing.amount_cents, status=existing.status,
            balance_after_cents=ledger_svc.balance_cents(db, user.id),
            note="Replay of the original request; no second hold was placed.",
        )
    try:
        kyc_svc.require_kyc_for_withdrawal(db, user.id, body.amount_cents)
        withdrawal = Withdrawal(
            user_id=user.id, amount_cents=body.amount_cents,
            destination_label=body.destination_label,
            idempotency_key=body.idempotency_key,
        )
        db.add(withdrawal)
        db.flush()
        entry, _ = ledger_svc.post(
            db, user_id=user.id, kind="withdrawal_hold", amount_cents=-body.amount_cents,
            idempotency_key=f"withdrawal:{withdrawal.id}:hold",
            ref_type="withdrawal", ref_id=withdrawal.id,
        )
        db.commit()
    except DomainError as exc:
        db.rollback()
        raise HTTPException(exc.status_code, exc.message)
    return WithdrawalOut(
        id=withdrawal.id, amount_cents=withdrawal.amount_cents, status=withdrawal.status,
        balance_after_cents=entry.balance_after_cents,
        note="Hold placed and pending review. No money has been sent -- "
             "there is no payout rail wired into this skeleton.",
    )
