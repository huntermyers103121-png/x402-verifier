"""Password hashing (stdlib PBKDF2) + JWT (HS256).

Demo mode falls back to a throwaway secret so the skeleton runs locally;
outside demo mode config.validate() refuses to start without a real one.
"""
import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, Header, HTTPException
from sqlalchemy.orm import Session

from ..config import settings
from ..database import get_db
from ..models.user import User

_ITERATIONS = 210_000
_DEMO_SECRET = "demo-only-secret-do-not-use-in-production-0000"


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, _ITERATIONS)
    return f"pbkdf2_sha256${_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, iterations, salt_hex, digest_hex = stored.split("$")
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(salt_hex), int(iterations)
        )
    except (ValueError, AttributeError):
        return False
    return hmac.compare_digest(digest.hex(), digest_hex)


def _secret() -> str:
    return settings.jwt_secret or _DEMO_SECRET


def issue_token(user: User) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {"sub": user.id, "email": user.email, "iat": now,
         "exp": now + timedelta(hours=settings.jwt_expire_hours)},
        _secret(), algorithm="HS256",
    )


def current_user(
    authorization: str = Header(default=""), db: Session = Depends(get_db)
) -> User:
    if not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "missing bearer token")
    try:
        claims = jwt.decode(authorization[7:], _secret(), algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(401, "invalid or expired token")
    user = db.get(User, claims.get("sub", ""))
    if user is None:
        raise HTTPException(401, "user no longer exists")
    return user


def require_admin(
    x_admin_token: str = Header(default=""),
    authorization: str = Header(default=""),
    db: Session = Depends(get_db),
) -> None:
    """Admin = matching X-Admin-Token (if one is configured) OR an is_admin user.
    With neither configured, admin endpoints are closed -- not open."""
    if settings.admin_token and hmac.compare_digest(x_admin_token, settings.admin_token):
        return
    if authorization.lower().startswith("bearer "):
        try:
            claims = jwt.decode(authorization[7:], _secret(), algorithms=["HS256"])
            user = db.get(User, claims.get("sub", ""))
            if user is not None and user.is_admin:
                return
        except jwt.PyJWTError:
            pass
    raise HTTPException(403, "admin access required")
