from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..database import get_db
from ..models.pack import Pack
from ..schemas.pack import PackOut
from ..services import inventory as inventory_svc

router = APIRouter(prefix="/packs", tags=["packs"])


@router.get("", response_model=list[PackOut])
def list_packs(db: Session = Depends(get_db)):
    packs = db.scalars(select(Pack).where(Pack.active.is_(True)).order_by(Pack.price_cents))
    return [
        PackOut(id=p.id, name=p.name, price_cents=p.price_cents,
                available_count=inventory_svc.available_count(db, p.id))
        for p in packs
    ]
