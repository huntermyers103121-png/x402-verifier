"""3-day vault: expired vaulted items auto-sell back at fresh FMV.

Shipping-requested items are never auto-sold. An item whose FMV is stale is
SKIPPED and reported, not sold blind -- it stays vaulted for the next run.
Each item commits separately so one bad card cannot block the batch.
"""
import json
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models.ownership import Ownership
from . import buyback
from .errors import DomainError


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def request_shipping(db: Session, *, ownership: Ownership, address: dict) -> Ownership:
    if ownership.status != "vaulted":
        raise DomainError(f"cannot request shipping while status is {ownership.status}", 409)
    ownership.status = "shipping_requested"
    ownership.shipping_address_json = json.dumps(address)
    db.flush()
    return ownership


def run_autosell(db: Session, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    expired = list(
        db.scalars(select(Ownership).where(Ownership.status == "vaulted"))
    )
    expired = [o for o in expired if _aware(o.vault_expires_at) <= now]
    sold, skipped = [], []
    for ownership in expired:
        try:
            amount, _balance, _replayed = buyback.sell_back(
                db, ownership=ownership, kind="vault_autosell"
            )
            db.commit()
            sold.append({"ownership_id": ownership.id, "buyback_cents": amount})
        except DomainError as exc:
            db.rollback()
            skipped.append({"ownership_id": ownership.id, "reason": exc.message})
    return {"checked": len(expired), "sold": sold, "skipped": skipped}
