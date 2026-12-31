from datetime import datetime

from sqlalchemy import DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from ..database import Base
from .user import new_id, utcnow


class Card(Base):
    """One physical graded card. cert_number is the grader's cert (unique when present).

    fmv_cents is a price-oracle value, not truth: it carries its source and
    timestamp so buyback can refuse to price off a stale quote.
    """

    __tablename__ = "cards"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(300))
    set_name: Mapped[str] = mapped_column(String(300), default="")
    grade: Mapped[str] = mapped_column(String(50), default="")
    cert_number: Mapped[str | None] = mapped_column(String(100), unique=True, nullable=True)
    fmv_cents: Mapped[int] = mapped_column(Integer, default=0)
    fmv_source: Mapped[str] = mapped_column(String(200), default="unset")
    fmv_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
