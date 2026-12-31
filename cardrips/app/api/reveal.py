import json

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..database import get_db
from ..models.card import Card
from ..models.user import User
from ..schemas.reveal import CardOut, RipIn, RipOut, SeedCommitmentOut, SeedRotateOut
from ..services import reveal as reveal_svc
from ..services.auth import current_user
from ..services.errors import DomainError

router = APIRouter(prefix="/reveal", tags=["reveal"])


def card_out(card: Card) -> CardOut:
    return CardOut(id=card.id, name=card.name, set_name=card.set_name, grade=card.grade,
                   cert_number=card.cert_number, fmv_cents=card.fmv_cents,
                   fmv_source=card.fmv_source)


@router.get("/commitment", response_model=SeedCommitmentOut)
def commitment(user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Fetch this BEFORE ripping: it is the hash the house is bound to."""
    sess = reveal_svc.active_session(db, user.id)
    db.commit()
    return SeedCommitmentOut(server_seed_hash=sess.server_seed_hash,
                             client_seed=sess.client_seed, next_nonce=sess.nonce)


@router.post("/rotate", response_model=SeedRotateOut)
def rotate(user: User = Depends(current_user), db: Session = Depends(get_db)):
    old, new = reveal_svc.rotate_session(db, user.id)
    db.commit()
    return SeedRotateOut(revealed_server_seed=old.server_seed,
                         revealed_server_seed_hash=old.server_seed_hash,
                         new_server_seed_hash=new.server_seed_hash)


@router.post("/rip", response_model=RipOut)
def rip(body: RipIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    try:
        record, card, ownership, balance_after, replayed = reveal_svc.rip(
            db, user=user, pack_id=body.pack_id, client_seed=body.client_seed,
            idempotency_key=body.idempotency_key,
        )
        db.commit()
    except DomainError as exc:
        db.rollback()
        raise HTTPException(exc.status_code, exc.message)
    return RipOut(
        reveal_id=record.id, ownership_id=ownership.id, card=card_out(card),
        price_cents=record.price_cents, balance_after_cents=balance_after,
        vault_expires_at=ownership.vault_expires_at.isoformat(),
        server_seed_hash=record.server_seed_hash, client_seed=record.client_seed,
        nonce=record.nonce, selected_index=record.selected_index,
        eligible_count=len(json.loads(record.eligible_ids_json)), replayed=replayed,
    )
