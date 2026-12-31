from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from ..database import Base
from .user import new_id, utcnow

# InventoryItem.status: available -> vaulted -> (sold_back: available again | shipped)
# RevealSession: per-user provably-fair seed commitment.
# RevealRecord: immutable audit row for one rip.


class InventoryItem(Base):
    __tablename__ = "inventory_items"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    pack_id: Mapped[str] = mapped_column(ForeignKey("packs.id"), index=True)
    card_id: Mapped[str] = mapped_column(ForeignKey("cards.id"), unique=True)
    status: Mapped[str] = mapped_column(String(30), default="available", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class RevealSession(Base):
    __tablename__ = "reveal_sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    server_seed: Mapped[str] = mapped_column(String(128))  # secret until rotation
    server_seed_hash: Mapped[str] = mapped_column(String(64))  # published commitment
    client_seed: Mapped[str] = mapped_column(String(200), default="")
    nonce: Mapped[int] = mapped_column(Integer, default=0)
    active: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    revealed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class RevealRecord(Base):
    __tablename__ = "reveal_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    pack_id: Mapped[str] = mapped_column(ForeignKey("packs.id"))
    session_id: Mapped[str] = mapped_column(ForeignKey("reveal_sessions.id"))
    inventory_item_id: Mapped[str] = mapped_column(ForeignKey("inventory_items.id"))
    card_id: Mapped[str] = mapped_column(ForeignKey("cards.id"))
    ownership_id: Mapped[str] = mapped_column(String(36), unique=True)
    client_seed: Mapped[str] = mapped_column(String(200))
    nonce: Mapped[int] = mapped_column(Integer)
    server_seed_hash: Mapped[str] = mapped_column(String(64))
    eligible_ids_json: Mapped[str] = mapped_column(Text)  # snapshot the index was drawn from
    selected_index: Mapped[int] = mapped_column(Integer)
    price_cents: Mapped[int] = mapped_column(Integer)
    idempotency_key: Mapped[str] = mapped_column(String(200), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
