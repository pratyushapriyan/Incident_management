# auth.py
from datetime import datetime, timedelta
from typing import List, Optional

from fastapi import Request, HTTPException, Depends
from jose import JWTError, jwt
from passlib.context import CryptContext
from sqlalchemy.orm import Session

from database import get_db
from models import User, UserRole, Role

SECRET_KEY = "CHANGE_THIS_TO_A_LONG_RANDOM_SECRET_KEY_1234567890"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 480  # 8 hours

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


# Password helpers
def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    return pwd_context.verify(plain_password, password_hash)


# JWT helpers
def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def decode_access_token(token: str) -> dict:
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid or expired token")


# Get current user from request using cookie access_token
def get_current_user_from_request(
    request: Request,
    db: Session = Depends(get_db),
) -> User:
    token = request.cookies.get("access_token")
    if not token:
        raise HTTPException(status_code=401, detail="Not logged in")

    payload = decode_access_token(token)
    user_id = payload.get("sub")
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid token")

    try:
        uid = int(user_id)
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid token subject")

    user = db.query(User).filter(User.user_id == uid, User.is_active == 1).first()
    if not user:
        raise HTTPException(status_code=401, detail="Inactive or missing user")

    return user


# Role helpers
def get_user_roles(db: Session, user_id: int) -> List[str]:
    """
    Return list of role names for a user (active roles only).
    """
    rows = (
        db.query(Role.name)
        .join(UserRole, UserRole.role_id == Role.role_id)
        .filter(UserRole.user_id == user_id, Role.is_active == 1)
        .all()
    )
    return [r[0] for r in rows]


# Backwards-compatible wrapper used in templates / routes if needed
def get_logged_in_user(request: Request, db: Session = Depends(get_db)):
    """
    Convenience wrapper that returns user or None (used by templates/routes).
    """
    try:
        return get_current_user_from_request(request, db)
    except HTTPException:
        return None


# Dependency factory to require at least one role (case-insensitive)
def require_roles(*required_roles: str):
    """
    Usage: Depends(require_roles("ADMIN","Manager"))
    Role matching is case-insensitive.
    """
    required_lower = {r.lower() for r in required_roles}

    async def verify(request: Request, db: Session = Depends(get_db)):
        user = get_current_user_from_request(request, db)
        user_roles = {r.lower() for r in get_user_roles(db, user.user_id)}
        if not user_roles.intersection(required_lower):
            raise HTTPException(status_code=403, detail="Insufficient permissions")
        return user

    return verify
