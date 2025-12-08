# auth.py
from datetime import datetime, timedelta
from typing import List, Optional

from fastapi import Request, HTTPException, status, Depends
from jose import JWTError, jwt
from passlib.context import CryptContext
from sqlalchemy.orm import Session

from database import get_db
from models import User, UserRole, Role

# ---------- CONFIG ----------
# CHANGE THIS SECRET in production to a long, random string
SECRET_KEY = "CHANGE_THIS_TO_A_LONG_RANDOM_SECRET_KEY_1234567890"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 8  # 8 hours

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


# ---------- PASSWORD HELPERS ----------
def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    return pwd_context.verify(plain_password, password_hash)


# ---------- JWT ----------
def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def decode_access_token(token: str) -> dict:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
        )


# ---------- CURRENT USER ----------
def get_current_user_from_request(
    request: Request,
    db: Session = Depends(get_db),
) -> User:
    token = request.cookies.get("access_token")
    if not token:
        raise HTTPException(status_code=401, detail="Not logged in")

    payload = decode_access_token(token)
    user_id = payload.get("sub")
    if user_id is None:
        raise HTTPException(status_code=401, detail="Invalid token")

    user = db.query(User).filter(User.user_id == int(user_id), User.is_active == 1).first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found or inactive")
    return user


def get_user_roles(db: Session, user_id: int) -> List[str]:
    q = (
        db.query(Role.name)
        .join(UserRole, UserRole.role_id == Role.role_id)
        .filter(UserRole.user_id == user_id, Role.is_active == 1)
    )
    return [row[0] for row in q.all()]


def require_roles(*required_roles: str):
    """Dependency factory: require at least one of the roles."""

    async def dependency(
        request: Request,
        db: Session = Depends(get_db),
    ):
        user = get_current_user_from_request(request, db)
        roles = set(get_user_roles(db, user.user_id))
        if not roles.intersection(required_roles):
            raise HTTPException(status_code=403, detail="Insufficient permissions")
        return user

    return dependency
