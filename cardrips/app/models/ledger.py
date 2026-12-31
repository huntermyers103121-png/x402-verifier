from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from ..database import Base
from .user import new_id, utcnow

# LedgerEntry.amount_cents is signed; balance is the running sum and is also
# stamped on each row (balance_after_cents) so drift is detectable.
# idempotency_key is UNIQUE: replaying a request returns the original row
# instead of moving money twice. A credit here is an internal liability,
# not settled money -- see README.


class LedgerEntry(Base):
    __tablename__ = "ledger_entries"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    kind: Mapped[str] = mapped_column(String(40))  # demo_deposit|pack_purchase|buyback|withdrawal_hold|withdrawal_refund
    amount_cents: Mapped[int] = mapped_column(Integer)
    balance_after_cents: Mapped[int] = mapped_column(Integer)
    idempotency_key: Mapped[str] = mapped_column(String(200), unique=True)
    ref_type: Mapped[str] = mapped_column(String(40), default="")
    ref_id: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Withdrawal(Base):
    """A withdrawal request. Approving one does NOT send money -- there is no
    payout rail wired in. Status: pending_review -> approved_pending_payout | rejected_refunded
    """

    __tablename__ = "withdrawals"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    amount_cents: Mapped[int] = mapped_column(Integer)
    destination_label: Mapped[str] = mapped_column(String(200), default="")  # label only, never account numbers
    status: Mapped[str] = mapped_column(String(40), default="pending_review", index=True)
    idempotency_key: Mapped[str] = mapped_column(String(200), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
