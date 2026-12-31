from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..database import get_db
from ..models.card import Card
from ..models.ownership import Ownership
from ..models.user import User
from ..schemas.cash import SellBackOut
from ..schemas.reveal import ShipIn, VaultItemOut
from ..services import buyback as buyback_svc
from ..services import vault as vault_svc
from ..services.auth import current_user
from ..services.errors import DomainError
from .reveal import card_out

router = APIRouter(prefix="/vault", tags=["vault"])


def _own(db: Session, user: User, ownership_id: str) -> Ownership:
    ownership = db.get(Ownership, ownership_id)
    if ownership is None or ownership.user_id != user.id:
        raise HTTPException(404, "vault item not found")
    return ownership


@router.get("", response_model=list[VaultItemOut])
def list_vault(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.scalars(
        select(Ownership).where(Ownership.user_id == user.id)
        .order_by(Ownership.acquired_at.desc())
    )
    out = []
    for o in rows:
        card = db.get(Card, o.card_id)
        out.append(VaultItemOut(
            ownership_id=o.id, card=card_out(card), status=o.status,
            acquired_at=o.acquired_at.isoformat(),
            vault_expires_at=o.vault_expires_at.isoformat(),
            buyback_cents=o.buyback_cents,
        ))
    return out


@router.post("/{ownership_id}/sell-back", response_model=SellBackOut)
def sell_back(ownership_id: str, user: User = Depends(current_user),
              db: Session = Depends(get_db)):
    ownership = _own(db, user, ownership_id)
    try:
        amount, balance_after, replayed = buyback_svc.sell_back(db, ownership=ownership)
        db.commit()
    except DomainError as exc:
        db.rollback()
        raise HTTPException(exc.status_code, exc.message)
    return SellBackOut(ownership_id=ownership_id, buyback_cents=amount,
                       balance_after_cents=balance_after, replayed=replayed)


@router.post("/{ownership_id}/ship")
def ship(ownership_id: str, body: ShipIn, user: User = Depends(current_user),
         db: Session = Depends(get_db)):
    ownership = _own(db, user, ownership_id)
    try:
        vault_svc.request_shipping(db, ownership=ownership, address=body.model_dump())
        db.commit()
    except DomainError as exc:
        db.rollback()
        raise HTTPException(exc.status_code, exc.message)
    return {"ownership_id": ownership_id, "status": ownership.status,
            "note": "Shipping requested; the 3-day auto-sell no longer applies to this card."}
