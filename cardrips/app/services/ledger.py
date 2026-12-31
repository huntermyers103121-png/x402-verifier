"""Cash ledger. Services flush; the API layer commits, so a rip's debit,
inventory claim, and ownership row land in ONE transaction or not at all.
"""
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models.ledger import LedgerEntry
from ..models.user import User
from .errors import DomainError


def balance_cents(db: Session, user_id: str) -> int:
    total = db.scalar(
        select(func.coalesce(func.sum(LedgerEntry.amount_cents), 0)).where(
            LedgerEntry.user_id == user_id
        )
    )
    return int(total or 0)


def post(
    db: Session,
    *,
    user_id: str,
    kind: str,
    amount_cents: int,
    idempotency_key: str,
    ref_type: str = "",
    ref_id: str = "",
) -> tuple[LedgerEntry, bool]:
    """Append one entry. Returns (entry, created). A replay with the same key
    and same facts returns the original; same key, different facts is a conflict.
    Balance may never go negative.
    """
    if amount_cents == 0:
        raise DomainError("amount_cents must be non-zero")
    existing = db.scalar(
        select(LedgerEntry).where(LedgerEntry.idempotency_key == idempotency_key)
    )
    if existing is not None:
        if (existing.user_id, existing.kind, existing.amount_cents) != (user_id, kind, amount_cents):
            raise DomainError("idempotency_key already used for a different entry", 409)
        return existing, False

    # Serialize per-user balance changes on Postgres; harmless on SQLite.
    db.execute(select(User.id).where(User.id == user_id).with_for_update())
    new_balance = balance_cents(db, user_id) + amount_cents
    if new_balance < 0:
        raise DomainError("insufficient balance", 402)
    entry = LedgerEntry(
        user_id=user_id,
        kind=kind,
        amount_cents=amount_cents,
        balance_after_cents=new_balance,
        idempotency_key=idempotency_key,
        ref_type=ref_type,
        ref_id=ref_id,
    )
    db.add(entry)
    db.flush()
    return entry, True
