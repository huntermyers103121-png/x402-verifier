from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..database import get_db
from ..models.user import User
from ..schemas.common import LoginIn, RegisterIn, TokenOut
from ..services import auth as auth_svc
from ..services import kyc as kyc_svc

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/register", response_model=TokenOut)
def register(body: RegisterIn, db: Session = Depends(get_db)):
    email = body.email.strip().lower()
    if "@" not in email:
        raise HTTPException(422, "email must contain @")
    if db.scalar(select(User.id).where(User.email == email)):
        raise HTTPException(409, "email already registered")
    user = User(email=email, password_hash=auth_svc.hash_password(body.password))
    db.add(user)
    db.flush()
    kyc_svc.get_or_create(db, user.id)
    db.commit()
    return TokenOut(access_token=auth_svc.issue_token(user), user_id=user.id, email=user.email)


@router.post("/login", response_model=TokenOut)
def login(body: LoginIn, db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.email == body.email.strip().lower()))
    if user is None or not auth_svc.verify_password(body.password, user.password_hash):
        raise HTTPException(401, "invalid email or password")
    return TokenOut(access_token=auth_svc.issue_token(user), user_id=user.id, email=user.email)
