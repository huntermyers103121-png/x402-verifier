"""FMV price oracle placeholder.

There is no live price feed wired in. Values are set by an admin (or a future
oracle job) with source + timestamp, and buyback REFUSES to price off a quote
older than FMV_MAX_AGE_HOURS instead of guessing. A 100%-of-FMV buyback is
only as honest as this number -- whoever controls FMV controls payouts.
"""
from datetime import datetime, timedelta, timezone

from ..config import settings
from ..models.card import Card
from .errors import DomainError


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def fresh_fmv_cents(card: Card, now: datetime | None = None) -> int:
    now = now or datetime.now(timezone.utc)
    if card.fmv_updated_at is None or card.fmv_cents <= 0:
        raise DomainError(f"no FMV on file for card {card.id}; buyback held", 409)
    if _aware(card.fmv_updated_at) < now - timedelta(hours=settings.fmv_max_age_hours):
        raise DomainError("FMV quote is stale; buyback held until it is refreshed", 409)
    return card.fmv_cents


def buyback_amount_cents(card: Card, now: datetime | None = None) -> int:
    return fresh_fmv_cents(card, now) * settings.buyback_bps // 10_000
