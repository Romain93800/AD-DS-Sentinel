"""Authentication: argon2id password hashing, JWT session tokens, brute-force lockout."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_db
from ..models import User
from .rbac import ROLES

_hasher = PasswordHasher()  # argon2id, library defaults (RFC 9106 recommendations)
_bearer = HTTPBearer(auto_error=False)

MAX_FAILED_LOGINS = 5
LOCKOUT_MINUTES = 15
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,64}$")


def validate_password_strength(password: str) -> None:
    problems = []
    if len(password) < 12:
        problems.append("au moins 12 caractères")
    classes = sum(bool(re.search(p, password)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if classes < 3:
        problems.append("au moins 3 classes de caractères (minuscules, majuscules, chiffres, symboles)")
    if problems:
        raise HTTPException(422, "Mot de passe trop faible : " + ", ".join(problems))


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def create_token(user: User) -> str:
    s = get_settings()
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user.username,
        "role": user.role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=s.jwt_ttl_minutes)).timestamp()),
    }
    return jwt.encode(payload, s.resolved_jwt_secret(), algorithm=s.jwt_algorithm)


def authenticate(db: Session, username: str, password: str) -> User | None:
    user = db.scalar(select(User).where(User.username == username))
    now = datetime.now(timezone.utc)
    if user is None:
        _hasher.hash(password)  # constant-ish time to avoid user enumeration
        return None
    locked_until = user.locked_until
    if locked_until is not None and locked_until.tzinfo is None:
        locked_until = locked_until.replace(tzinfo=timezone.utc)
    if not user.active or (locked_until and locked_until > now):
        return None
    if not verify_password(user.password_hash, password):
        user.failed_logins += 1
        if user.failed_logins >= MAX_FAILED_LOGINS:
            user.locked_until = now + timedelta(minutes=LOCKOUT_MINUTES)
            user.failed_logins = 0
        db.commit()
        return None
    user.failed_logins = 0
    user.locked_until = None
    user.last_login = now
    if _hasher.check_needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
    db.commit()
    return user


def get_current_user(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Session = Depends(get_db),
) -> User:
    if creds is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Authentification requise",
                            headers={"WWW-Authenticate": "Bearer"})
    s = get_settings()
    try:
        payload = jwt.decode(creds.credentials, s.resolved_jwt_secret(), algorithms=[s.jwt_algorithm])
    except jwt.PyJWTError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Jeton invalide ou expiré",
                            headers={"WWW-Authenticate": "Bearer"})
    user = db.scalar(select(User).where(User.username == payload.get("sub")))
    if user is None or not user.active or user.role not in ROLES:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Compte inactif")
    request.state.user = user
    return user
