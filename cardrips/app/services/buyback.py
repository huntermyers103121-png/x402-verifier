"""Instant buyback: credit the cash ledger at BUYBACK_BPS of fresh FMV.

The credit is keyed to the ownership row itself (buyback:<ownership_id>),
so no retry, double-tap, or auto-sell race can ever credit it twice.
The card returns to the available pool -- that is the house model, stated
plainly so nobody mistakes it for the card leaving inventory.
"""
from sqlalchemy.orm import Session

from ..models.card import Card
from ..models.inventory import InventoryItem
from ..models.ownership import Ownership
from ..models.user import utcnow
from . import fmv, ledger
from .errors import DomainError


def sell_back(
    db: Session, *, ownership: Ownership, kind: str = "buyback"
) -> tuple[int, int, bool]:
    """Returns (buyback_cents, balance_after_cents, replayed). Caller commits."""
    if ownership.status == "sold_back":
        return ownership.buyback_cents or 0, ledger.balance_cents(db, ownership.user_id), True
    if ownership.status != "vaulted":
        raise DomainError(
            f"cannot sell back while status is {ownership.status} "
            "(shipping already requested?)", 409,
        )
    card = db.get(Card, ownership.card_id)
    amount = fmv.buyback_amount_cents(card)  # raises (held) on stale/missing FMV
    entry, created = ledger.post(
        db, user_id=ownership.user_id, kind=kind, amount_cents=amount,
        idempotency_key=f"buyback:{ownership.id}",
        ref_type="ownership", ref_id=ownership.id,
    )
    ownership.status = "sold_back"
    ownership.buyback_cents = amount
    ownership.closed_at = utcnow()
    item = db.get(InventoryItem, ownership.inventory_item_id)
    if item is not None:
        item.status = "available"
    db.flush()
    return amount, entry.balance_after_cents, not created
