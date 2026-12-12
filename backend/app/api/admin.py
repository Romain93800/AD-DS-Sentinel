"""Settings, users, audit trail, PowerShell engine status and read-only diagnostics."""
from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import settings_store
from ..db import get_db
from ..engine.base import DEFAULT_THRESHOLDS
from ..jobs.scans import MODULES
from ..models import AuditLog, User
from ..powershell.literals import is_valid
from ..powershell.runner import RESULT_MARKER, engine_status, run_command_text
from ..security import audit
from ..security.auth import USERNAME_RE, hash_password, validate_password_strength
from ..security.rbac import ROLES, require
from .auth import client_ip, user_out

router = APIRouter(prefix="/api", tags=["admin"])


# ---------------------------------------------------------------- settings
class SettingsIn(BaseModel):
    thresholds: dict[str, Any] | None = None
    remediation_mode: Literal["analysis", "assisted", "controlled"] | None = None
    four_eyes: bool | None = None
    collector: dict[str, Any] | None = None
    report_redaction: bool | None = None


@router.get("/settings")
def get_settings_(db: Session = Depends(get_db), _=Depends(require("read"))):
    return {**settings_store.get_all(db), "collector_modules": MODULES}


@router.put("/settings")
def put_settings(body: SettingsIn, request: Request, db: Session = Depends(get_db), user=Depends(require("settings.manage"))):
    changes = body.model_dump(exclude_none=True)
    if "thresholds" in changes:
        clean = {}
        for k, v in changes["thresholds"].items():
            if k not in DEFAULT_THRESHOLDS:
                raise HTTPException(422, f"Seuil inconnu : {k}")
            default = DEFAULT_THRESHOLDS[k]
            if isinstance(default, bool):
                if not isinstance(v, bool):
                    raise HTTPException(422, f"{k} doit être un booléen")
            elif not isinstance(v, int) or isinstance(v, bool) or not (0 < v <= 3650):
                raise HTTPException(422, f"{k} doit être un entier entre 1 et 3650")
            clean[k] = v
        changes["thresholds"] = clean
    if "collector" in changes:
        c = changes["collector"]
        server = str(c.get("server") or "").strip()
        if server and not is_valid(server, "hostname"):
            raise HTTPException(422, "Nom de contrôleur de domaine invalide")
        mods = [m for m in (c.get("modules") or []) if m in MODULES]
        changes["collector"] = {"server": server, "skip_host_checks": bool(c.get("skip_host_checks")), "modules": mods}
    for k, v in changes.items():
        settings_store.put(db, k, v)
    audit.record(db, user.username, "settings.update", None, changes, client_ip(request))
    return settings_store.get_all(db)


# ---------------------------------------------------------------- users
class UserIn(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=12, max_length=256)
    role: Literal["viewer", "auditor", "operator", "admin"]


class UserPatch(BaseModel):
    role: Literal["viewer", "auditor", "operator", "admin"] | None = None
    active: bool | None = None
    password: str | None = Field(None, min_length=12, max_length=256)


@router.get("/users")
def list_users(db: Session = Depends(get_db), _=Depends(require("users.manage"))):
    return [user_out(u) for u in db.scalars(select(User).order_by(User.username))]


@router.post("/users")
def create_user(body: UserIn, request: Request, db: Session = Depends(get_db), admin=Depends(require("users.manage"))):
    if not USERNAME_RE.match(body.username):
        raise HTTPException(422, "Identifiant invalide")
    if db.scalar(select(User).where(User.username == body.username)):
        raise HTTPException(409, "Utilisateur existant")
    validate_password_strength(body.password)
    u = User(username=body.username, password_hash=hash_password(body.password), role=body.role)
    db.add(u)
    db.commit()
    audit.record(db, admin.username, "users.create", f"user:{u.username}", {"role": u.role}, client_ip(request))
    return user_out(u)


@router.patch("/users/{user_id}")
def update_user(user_id: int, body: UserPatch, request: Request, db: Session = Depends(get_db), admin=Depends(require("users.manage"))):
    u = db.get(User, user_id)
    if u is None:
        raise HTTPException(404, "Utilisateur introuvable")
    if u.id == admin.id and (body.role not in (None, "admin") or body.active is False):
        raise HTTPException(409, "Un administrateur ne peut pas retirer ses propres droits")
    if body.role:
        u.role = body.role
    if body.active is not None:
        u.active = body.active
    if body.password:
        validate_password_strength(body.password)
        u.password_hash = hash_password(body.password)
    db.commit()
    audit.record(db, admin.username, "users.update", f"user:{u.username}",
                 {"role": body.role, "active": body.active, "password_changed": bool(body.password)}, client_ip(request))
    return user_out(u)


# ---------------------------------------------------------------- audit
@router.get("/audit")
def audit_log(limit: int = 300, action: str | None = None, db: Session = Depends(get_db), _=Depends(require("audit.read"))):
    q = select(AuditLog).order_by(AuditLog.id.desc()).limit(min(limit, 2000))
    if action:
        q = q.where(AuditLog.action.like(f"{action}%"))
    ok, broken = audit.verify_chain(db)
    return {"chain_valid": ok, "first_broken_id": broken,
            "entries": [{"id": e.id, "ts": e.ts.isoformat(), "username": e.username, "action": e.action, "target": e.target,
                         "details": e.details, "source_ip": e.source_ip, "hash": e.hash} for e in db.scalars(q)]}


# ---------------------------------------------------------------- PowerShell engine
# Fixed, read-only diagnostic commands. There is deliberately NO free-form command execution:
# a web console able to run arbitrary PowerShell under the service identity would be a
# domain-compromise primitive.
DIAGNOSTICS: dict[str, dict[str, str]] = {
    "domain": {"label": "Informations du domaine", "command": "Get-ADDomain | Select-Object DNSRoot, NetBIOSName, DomainMode, PDCEmulator, InfrastructureMaster"},
    "forest": {"label": "Informations de la forêt", "command": "Get-ADForest | Select-Object Name, ForestMode, SchemaMaster, DomainNamingMaster, Domains, Sites"},
    "dcs": {"label": "Contrôleurs de domaine", "command": "Get-ADDomainController -Filter * | Select-Object Name, HostName, Site, OperatingSystem, IsGlobalCatalog, IsReadOnly"},
    "password_policy": {"label": "Politique de mot de passe", "command": "Get-ADDefaultDomainPasswordPolicy"},
    "trusts": {"label": "Relations d'approbation", "command": "Get-ADTrust -Filter * | Select-Object Name, Direction, TrustType, SIDFilteringQuarantined, SIDFilteringForestAware"},
    "replication": {"label": "Échecs de réplication", "command": "Get-ADReplicationFailure -Target (Get-ADDomain).DNSRoot -Scope Domain"},
    "whoami": {"label": "Identité d'exécution", "command": "[Security.Principal.WindowsIdentity]::GetCurrent().Name; whoami /groups"},
}


@router.get("/powershell/status")
def ps_status(_=Depends(require("read"))):
    return {**engine_status(), "diagnostics": [{"id": k, "label": v["label"], "command": v["command"]} for k, v in DIAGNOSTICS.items()]}


@router.post("/powershell/diagnostics/{diag_id}")
def run_diagnostic(diag_id: str, request: Request, db: Session = Depends(get_db), user=Depends(require("diagnostic.run"))):
    d = DIAGNOSTICS.get(diag_id)
    if d is None:
        raise HTTPException(404, "Diagnostic inconnu")
    cmd = f"$ErrorActionPreference='Stop'; Import-Module ActiveDirectory; {d['command']} | Format-List | Out-String -Width 200"
    res = run_command_text(cmd, timeout=120)
    audit.record(db, user.username, "powershell.diagnostic", diag_id, {"ok": res.ok, "duration_ms": res.duration_ms}, client_ip(request))
    return {"id": diag_id, "command": d["command"], "ok": res.ok, "output": res.stdout[-50000:].replace(RESULT_MARKER, ""),
            "error": res.error, "duration_ms": res.duration_ms}
