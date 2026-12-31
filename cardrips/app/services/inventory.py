from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models.card import Card
from ..models.inventory import InventoryItem
from ..models.pack import Pack
from ..models.user import utcnow
from .errors import DomainError


def available_count(db: Session, pack_id: str) -> int:
    return int(
        db.scalar(
            select(func.count(InventoryItem.id)).where(
                InventoryItem.pack_id == pack_id, InventoryItem.status == "available"
            )
        )
        or 0
    )


def add_inventory(
    db: Session, *, pack_id: str, card_name: str, set_name: str, grade: str,
    cert_number: str | None, fmv_cents: int, fmv_source: str,
) -> InventoryItem:
    pack = db.get(Pack, pack_id)
    if pack is None:
        raise DomainError("pack not found", 404)
    if cert_number:
        dupe = db.scalar(select(Card.id).where(Card.cert_number == cert_number))
        if dupe:
            raise DomainError("a card with that cert_number already exists", 409)
    card = Card(
        name=card_name, set_name=set_name, grade=grade, cert_number=cert_number,
        fmv_cents=fmv_cents, fmv_source=fmv_source, fmv_updated_at=utcnow(),
    )
    db.add(card)
    db.flush()
    item = InventoryItem(pack_id=pack_id, card_id=card.id, status="available")
    db.add(item)
    db.flush()
    return item
