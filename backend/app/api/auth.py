from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import User
from ..security import audit
from ..security.auth import USERNAME_RE, authenticate, create_token, get_current_user, hash_password, validate_password_strength

router = APIRouter(prefix="/api/auth", tags=["auth"])


class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=1, max_length=256)


def client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def user_out(u: User) -> dict:
    return {"id": u.id, "username": u.username, "role": u.role, "active": u.active,
            "last_login": u.last_login.isoformat() if u.last_login else None}


@router.get("/status")
def setup_status(db: Session = Depends(get_db)):
    return {"setup_required": db.scalar(select(func.count(User.id))) == 0}


@router.post("/setup")
def setup(body: Credentials, request: Request, db: Session = Depends(get_db)):
    """Create the first administrator. Only possible while no user exists."""
    if db.scalar(select(func.count(User.id))) > 0:
        raise HTTPException(409, "Initialisation déjà effectuée")
    if not USERNAME_RE.match(body.username):
        raise HTTPException(422, "Identifiant invalide (3-64 caractères alphanumériques, . _ -)")
    validate_password_strength(body.password)
    user = User(username=body.username, password_hash=hash_password(body.password), role="admin")
    db.add(user)
    db.commit()
    audit.record(db, body.username, "auth.setup", f"user:{body.username}", {"role": "admin"}, client_ip(request))
    return {"token": create_token(user), "user": user_out(user)}


@router.post("/login")
def login(body: Credentials, request: Request, db: Session = Depends(get_db)):
    user = authenticate(db, body.username, body.password)
    if user is None:
        audit.record(db, body.username, "auth.login.failed", None, {}, client_ip(request))
        raise HTTPException(401, "Identifiants invalides ou compte verrouillé")
    audit.record(db, user.username, "auth.login", None, {}, client_ip(request))
    return {"token": create_token(user), "user": user_out(user)}


@router.get("/me")
def me(user: User = Depends(get_current_user)):
    return user_out(user)
