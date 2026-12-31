from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from ..database import Base
from .user import new_id, utcnow

# status: vaulted -> sold_back | shipping_requested -> shipped
# The 3-day timer only auto-sells status == "vaulted"; asking for shipping stops it.


class Ownership(Base):
    __tablename__ = "ownerships"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    inventory_item_id: Mapped[str] = mapped_column(ForeignKey("inventory_items.id"))
    card_id: Mapped[str] = mapped_column(ForeignKey("cards.id"))
    status: Mapped[str] = mapped_column(String(30), default="vaulted", index=True)
    acquired_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    vault_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    buyback_cents: Mapped[int | None] = mapped_column(Integer, nullable=True)
    shipping_address_json: Mapped[str | None] = mapped_column(Text, nullable=True)  # encrypt at rest in prod
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
