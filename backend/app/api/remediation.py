from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import settings_store
from ..db import get_db
from ..models import RemediationAction, RemediationPlan
from ..remediation import service
from ..security import audit
from ..security.rbac import require
from .auth import client_ip

router = APIRouter(prefix="/api/remediation", tags=["remediation"])


class PlanIn(BaseModel):
    scan_id: int
    finding_ids: list[int] = Field(min_length=1, max_length=500)
    object_ids: list[int] | None = None
    name: str = Field(min_length=1, max_length=200)


class Decision(BaseModel):
    approve: bool
    comment: str | None = Field(None, max_length=1000)


class Confirm(BaseModel):
    confirmation: str = Field(max_length=64)


def action_out(a: RemediationAction, full: bool = False) -> dict:
    d = {"id": a.id, "plan_id": a.plan_id, "finding_id": a.finding_id, "check_id": a.check_id, "title": a.title,
         "target_name": a.target_name, "target_dn": a.target_dn, "risk": a.risk, "executable": a.executable,
         "status": a.status, "requested_by": a.requested_by, "approved_by": a.approved_by,
         "approved_at": a.approved_at.isoformat() if a.approved_at else None, "executed_by": a.executed_by,
         "executed_at": a.executed_at.isoformat() if a.executed_at else None, "error": a.error,
         "has_rollback": bool(a.rollback_script), "has_verification": bool(a.verification_script)}
    if full:
        d.update(script=a.script, rollback_script=a.rollback_script, verification_script=a.verification_script,
                 explanation=a.explanation, prerequisites=a.prerequisites, changes=a.changes, output=a.output,
                 before_state=a.before_state, verification_result=a.verification_result)
    return d


def plan_out(p: RemediationPlan, full: bool = False) -> dict:
    counts: dict[str, int] = {}
    for a in p.actions:
        counts[a.status] = counts.get(a.status, 0) + 1
    d = {"id": p.id, "name": p.name, "scan_id": p.scan_id, "created_by": p.created_by, "created_at": p.created_at.isoformat(),
         "status": p.status, "actions_count": len(p.actions), "status_counts": counts,
         "skipped": json.loads(p.notes).get("skipped", []) if p.notes else []}
    if full:
        d["actions"] = [action_out(a) for a in p.actions]
    return d


@router.get("/mode")
def mode(db: Session = Depends(get_db), _=Depends(require("read"))):
    return {"mode": settings_store.get(db, "remediation_mode"), "four_eyes": settings_store.get(db, "four_eyes")}


@router.get("/plans")
def list_plans(db: Session = Depends(get_db), _=Depends(require("read"))):
    return [plan_out(p) for p in db.scalars(select(RemediationPlan).order_by(RemediationPlan.created_at.desc()))]


@router.post("/plans")
def create_plan(body: PlanIn, request: Request, db: Session = Depends(get_db), user=Depends(require("remediation.plan"))):
    plan = service.build_plan(db, user, body.scan_id, body.finding_ids, body.object_ids, body.name, client_ip(request))
    return plan_out(plan, full=True)


@router.get("/plans/{plan_id}")
def get_plan(plan_id: int, db: Session = Depends(get_db), _=Depends(require("read"))):
    p = db.get(RemediationPlan, plan_id)
    if p is None:
        raise HTTPException(404, "Plan introuvable")
    return plan_out(p, full=True)


@router.get("/plans/{plan_id}/script", response_class=PlainTextResponse)
def export_plan(plan_id: int, request: Request, db: Session = Depends(get_db), user=Depends(require("remediation.plan"))):
    p = db.get(RemediationPlan, plan_id)
    if p is None:
        raise HTTPException(404, "Plan introuvable")
    audit.record(db, user.username, "remediation.plan.export", f"plan:{plan_id}", {}, client_ip(request))
    return PlainTextResponse(service.export_plan_script(p), media_type="text/plain; charset=utf-8",
                             headers={"Content-Disposition": f'attachment; filename="adsentinel-plan-{plan_id}.ps1"'})


@router.post("/plans/{plan_id}/cancel")
def cancel_plan(plan_id: int, request: Request, db: Session = Depends(get_db), user=Depends(require("remediation.plan"))):
    p = db.get(RemediationPlan, plan_id)
    if p is None:
        raise HTTPException(404, "Plan introuvable")
    p.status = "cancelled"
    for a in p.actions:
        if a.status in ("pending", "approved"):
            a.status = "rejected"
    db.commit()
    audit.record(db, user.username, "remediation.plan.cancel", f"plan:{plan_id}", {}, client_ip(request))
    return plan_out(p, full=True)


@router.get("/actions/{action_id}")
def get_action(action_id: int, db: Session = Depends(get_db), _=Depends(require("read"))):
    a = db.get(RemediationAction, action_id)
    if a is None:
        raise HTTPException(404, "Action introuvable")
    return action_out(a, full=True)


@router.post("/actions/{action_id}/decision")
def decide(action_id: int, body: Decision, request: Request, db: Session = Depends(get_db), user=Depends(require("remediation.approve"))):
    return action_out(service.decide(db, user, action_id, body.approve, body.comment, client_ip(request)), full=True)


@router.post("/actions/{action_id}/execute")
def execute(action_id: int, body: Confirm, request: Request, db: Session = Depends(get_db), user=Depends(require("remediation.execute"))):
    return action_out(service.execute(db, user, action_id, body.confirmation, client_ip(request)), full=True)


@router.post("/actions/{action_id}/verify")
def verify(action_id: int, request: Request, db: Session = Depends(get_db), user=Depends(require("remediation.execute"))):
    return action_out(service.verify(db, user, action_id, client_ip(request)), full=True)


@router.post("/actions/{action_id}/rollback")
def rollback(action_id: int, body: Confirm, request: Request, db: Session = Depends(get_db), user=Depends(require("remediation.execute"))):
    return action_out(service.rollback(db, user, action_id, body.confirmation, client_ip(request)), full=True)
