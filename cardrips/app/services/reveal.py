"""Provably-fair reveal.

How it works:
  1. Before any rip, the user can fetch the commitment: SHA256(server_seed).
     The seed itself stays secret, so the house cannot change it afterwards
     without the hash changing.
  2. A rip draws index = HMAC_SHA256(server_seed, "client_seed:nonce:pack_id")
     mod (number of available items), over the available items sorted by id.
     The exact eligible-id snapshot is stored on the RevealRecord.
  3. Rotating the seed reveals the old one; anyone can then recompute every
     draw from that session and check it against the stored snapshots.

What this proves: the draw was not re-rolled after the commitment.
What it does NOT prove by itself: that the pool was honest before the
commitment (e.g. good cards quietly removed). That needs inventory audits /
a pre-committed pool list -- named plainly in the README, not papered over.
"""
import hashlib
import hmac
import json
import secrets
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..models.card import Card
from ..models.inventory import InventoryItem, RevealRecord, RevealSession
from ..models.ownership import Ownership
from ..models.pack import Pack
from ..models.user import User, utcnow
from . import ledger
from .errors import DomainError


def seed_hash(server_seed: str) -> str:
    return hashlib.sha256(server_seed.encode()).hexdigest()


def draw_index(server_seed: str, client_seed: str, nonce: int, pack_id: str, count: int) -> int:
    if count <= 0:
        raise DomainError("pack is sold out", 409)
    digest = hmac.new(
        server_seed.encode(), f"{client_seed}:{nonce}:{pack_id}".encode(), hashlib.sha256
    ).hexdigest()
    return int(digest[:16], 16) % count


def verify_draw(
    server_seed: str, client_seed: str, nonce: int, pack_id: str,
    eligible_ids: list[str], selected_id: str,
) -> bool:
    """Pure check anyone can run after seed rotation."""
    if seed_hash(server_seed) == "":
        return False
    idx = draw_index(server_seed, client_seed, nonce, pack_id, len(eligible_ids))
    return eligible_ids[idx] == selected_id


def active_session(db: Session, user_id: str) -> RevealSession:
    sess = db.scalar(
        select(RevealSession).where(
            RevealSession.user_id == user_id, RevealSession.active.is_(True)
        )
    )
    if sess is None:
        seed = secrets.token_hex(32)
        sess = RevealSession(
            user_id=user_id, server_seed=seed, server_seed_hash=seed_hash(seed),
            client_seed=secrets.token_hex(8), nonce=0, active=True,
        )
        db.add(sess)
        db.flush()
    return sess


def rotate_session(db: Session, user_id: str) -> tuple[RevealSession, RevealSession]:
    old = active_session(db, user_id)
    old.active = False
    old.revealed_at = utcnow()
    seed = secrets.token_hex(32)
    new = RevealSession(
        user_id=user_id, server_seed=seed, server_seed_hash=seed_hash(seed),
        client_seed=old.client_seed, nonce=0, active=True,
    )
    db.add(new)
    db.flush()
    return old, new


def rip(
    db: Session, *, user: User, pack_id: str, client_seed: str, idempotency_key: str
) -> tuple[RevealRecord, Card, Ownership, int, bool]:
    """Buy + reveal atomically. Returns (record, card, ownership, balance_after, replayed).
    Caller commits. A replayed idempotency_key returns the original rip and
    debits nothing.
    """
    existing = db.scalar(
        select(RevealRecord).where(RevealRecord.idempotency_key == idempotency_key)
    )
    if existing is not None:
        if existing.user_id != user.id or existing.pack_id != pack_id:
            raise DomainError("idempotency_key already used for a different rip", 409)
        card = db.get(Card, existing.card_id)
        ownership = db.get(Ownership, existing.ownership_id)
        return existing, card, ownership, ledger.balance_cents(db, user.id), True

    pack = db.get(Pack, pack_id)
    if pack is None or not pack.active:
        raise DomainError("pack not found or inactive", 404)

    items = list(
        db.scalars(
            select(InventoryItem)
            .where(InventoryItem.pack_id == pack_id, InventoryItem.status == "available")
            .order_by(InventoryItem.id)
            .with_for_update(skip_locked=True)
        )
    )
    if not items:
        raise DomainError("pack is sold out -- no charge made", 409)
    if ledger.balance_cents(db, user.id) < pack.price_cents:
        raise DomainError("insufficient balance -- no charge made", 402)

    sess = active_session(db, user.id)
    effective_client_seed = client_seed or sess.client_seed
    eligible_ids = [i.id for i in items]
    index = draw_index(sess.server_seed, effective_client_seed, sess.nonce, pack_id, len(items))
    item = items[index]
    card = db.get(Card, item.card_id)

    entry, _ = ledger.post(
        db, user_id=user.id, kind="pack_purchase", amount_cents=-pack.price_cents,
        idempotency_key=f"rip:{idempotency_key}:debit", ref_type="pack", ref_id=pack_id,
    )
    item.status = "vaulted"
    now = utcnow()
    ownership = Ownership(
        user_id=user.id, inventory_item_id=item.id, card_id=card.id, status="vaulted",
        acquired_at=now, vault_expires_at=now + timedelta(days=settings.vault_days),
    )
    db.add(ownership)
    db.flush()
    record = RevealRecord(
        user_id=user.id, pack_id=pack_id, session_id=sess.id,
        inventory_item_id=item.id, card_id=card.id, ownership_id=ownership.id,
        client_seed=effective_client_seed, nonce=sess.nonce,
        server_seed_hash=sess.server_seed_hash,
        eligible_ids_json=json.dumps(eligible_ids), selected_index=index,
        price_cents=pack.price_cents, idempotency_key=idempotency_key,
    )
    db.add(record)
    sess.client_seed = effective_client_seed
    sess.nonce += 1
    db.flush()
    return record, card, ownership, entry.balance_after_cents, False
