from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..models.kyc import KycRecord
from ..models.ledger import Withdrawal
from .errors import DomainError


def get_or_create(db: Session, user_id: str) -> KycRecord:
    rec = db.scalar(select(KycRecord).where(KycRecord.user_id == user_id))
    if rec is None:
        rec = KycRecord(user_id=user_id, status="unverified")
        db.add(rec)
        db.flush()
    return rec


def require_kyc_for_withdrawal(db: Session, user_id: str, amount_cents: int) -> None:
    """KYC gate: first-ever withdrawal, or any withdrawal over the threshold,
    requires verified status. Below-threshold repeat withdrawals pass."""
    rec = get_or_create(db, user_id)
    prior = db.scalar(
        select(Withdrawal.id).where(Withdrawal.user_id == user_id).limit(1)
    )
    if (prior is None or amount_cents > settings.kyc_threshold_cents) and rec.status != "verified":
        raise DomainError(
            f"KYC verification required before this withdrawal (status: {rec.status})", 403
        )
