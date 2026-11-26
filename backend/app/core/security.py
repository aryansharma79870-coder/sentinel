import hmac
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import jwt, JWTError
from passlib.context import CryptContext
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.db import get_db
from app.models.models import User

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
ALGORITHM = "HS256"

# auto_error=False so we can return a consistent 401 body instead of
# FastAPI's default 403 when the header is missing.
bearer_scheme = HTTPBearer(auto_error=False)


def hash_password(plain_password: str) -> str:
    return pwd_context.hash(plain_password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)


def create_access_token(subject: str) -> str:
    expire = datetime.now(timezone.utc) + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode = {"sub": subject, "exp": expire}
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=ALGORITHM)


def decode_access_token(token: str) -> str | None:
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[ALGORITHM])
        return payload.get("sub")
    except JWTError:
        return None


def _unauthorized(detail: str = "Not authenticated") -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def _user_from_token(token: str | None, db: Session) -> User:
    """Resolve a bearer token to a real user row, or raise 401."""
    if not token:
        raise _unauthorized()

    subject = decode_access_token(token)
    if not subject:
        raise _unauthorized("Invalid or expired token")

    try:
        user_id = uuid.UUID(subject)
    except (TypeError, ValueError):
        raise _unauthorized("Invalid token subject")

    user = db.query(User).filter(User.id == user_id).first()
    if user is None:
        raise _unauthorized("User no longer exists")
    return user


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Strict JWT dependency for dashboard endpoints."""
    return _user_from_token(credentials.credentials if credentials else None, db)


def get_scan_principal(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User | None:
    """Authenticate a scan request.

    Accepts either a user JWT (dashboard-initiated scans, so the incident is
    owned by that user) or the configured agent API key (host-level scans, so
    the incident is stored with owner_id = NULL).

    If no agent key is configured, only JWTs are accepted.
    """
    agent_key = request.headers.get("x-agent-key")
    configured_key = settings.AGENT_API_KEY

    if configured_key and agent_key and hmac.compare_digest(agent_key, configured_key):
        return None

    return _user_from_token(credentials.credentials if credentials else None, db)
