"""Remediation Center: planning, approval workflow, controlled execution, verification, rollback.

Safety rules enforced here (server side, whatever the UI does):
* Nothing runs unless remediation_mode == "controlled".
* Only actions in status "approved" can be executed, by an admin, with an explicit
  confirmation string equal to ``ACTION-<id>``.
* Four-eyes principle (setting ``four_eyes``): the approver must differ from the requester.
* Non-executable actions (manual procedures) can never be executed by the application.
* Every transition is written to the hash-chained audit log.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import settings_store
from ..collector.importer import load_snapshot
from ..config import get_settings
from ..engine.base import AnalysisContext, ObjectFinding
from ..engine.registry import get_check
from ..models import AffectedObject, Finding, RemediationAction, RemediationPlan, Scan, User
from ..powershell.literals import UnsafeValue, comment_safe
from ..powershell.runner import PSResult, run_file
from ..security import audit

EXECUTED_STATES = {"succeeded", "partial", "verified", "verification_failed", "rollback_failed"}


def _err(code: int, msg: str):
    raise HTTPException(code, msg)


def build_plan(db: Session, user: User, scan_id: int, finding_ids: list[int], object_ids: list[int] | None,
               name: str, ip: str | None) -> RemediationPlan:
    scan = db.get(Scan, scan_id)
    if scan is None or scan.status != "completed" or not scan.snapshot_path:
        _err(404, "Scan introuvable ou incomplet")
    findings = list(db.scalars(select(Finding).where(Finding.scan_id == scan_id, Finding.id.in_(finding_ids),
                                                     Finding.status == "fail")))
    if not findings:
        _err(400, "Aucun constat en échec sélectionné")
    snap = load_snapshot(scan.snapshot_path)
    ctx = AnalysisContext(snap, settings_store.get(db, "thresholds"))
    plan = RemediationPlan(name=name[:200], scan_id=scan_id, created_by=user.username)
    skipped = []
    wanted = set(object_ids or [])
    for f in findings:
        check_cls = get_check(f.check_id)
        if check_cls is None:
            continue
        check = check_cls()
        for o in f.objects:
            if wanted and o.id not in wanted:
                continue
            obj = ObjectFinding(name=o.name, object_type=o.object_type, distinguished_name=o.distinguished_name,
                                domain=o.domain, sid=o.sid, attribute=o.attribute, current_value=o.current_value,
                                recommended_value=o.recommended_value, details=o.details or {})
            try:
                step = check.remediation(obj, ctx)
            except (UnsafeValue, KeyError, ValueError) as exc:
                skipped.append({"object": o.name, "check": f.check_id, "reason": str(exc)})
                continue
            if step is None:
                skipped.append({"object": o.name, "check": f.check_id, "reason": "aucune remédiation automatisable"})
                continue
            plan.actions.append(RemediationAction(
                finding_id=f.id, check_id=f.check_id, title=step.title[:255], target_name=o.name[:255],
                target_dn=o.distinguished_name, risk=step.risk, executable=step.executable, script=step.script,
                rollback_script=step.rollback_script, verification_script=step.verification_script,
                explanation=step.explanation, prerequisites=step.prerequisites, changes=step.changes,
                requested_by=user.username, status="pending"))
    if not plan.actions:
        _err(400, "Aucune action générée : " + "; ".join(s["reason"] for s in skipped[:5]))
    plan.notes = json.dumps({"skipped": skipped}, ensure_ascii=False) if skipped else None
    db.add(plan)
    db.commit()
    audit.record(db, user.username, "remediation.plan.create", f"plan:{plan.id}",
                 {"scan_id": scan_id, "findings": finding_ids, "actions": len(plan.actions), "skipped": len(skipped)}, ip)
    return plan


def _get_action(db: Session, action_id: int) -> RemediationAction:
    a = db.get(RemediationAction, action_id)
    if a is None:
        _err(404, "Action introuvable")
    return a


def decide(db: Session, user: User, action_id: int, approve: bool, comment: str | None, ip: str | None) -> RemediationAction:
    a = _get_action(db, action_id)
    if a.status != "pending":
        _err(409, f"L'action est à l'état {a.status}, seule une action en attente peut être approuvée ou rejetée")
    if approve and settings_store.get(db, "four_eyes") and a.requested_by == user.username:
        _err(403, "Principe des quatre yeux : l'approbateur doit être différent du demandeur")
    a.status = "approved" if approve else "rejected"
    a.approved_by = user.username
    a.approved_at = datetime.now(timezone.utc)
    db.commit()
    audit.record(db, user.username, "remediation.approve" if approve else "remediation.reject", f"action:{a.id}",
                 {"check": a.check_id, "target": a.target_dn or a.target_name, "comment": comment,
                  "script_sha256": _sha(a.script)}, ip)
    return a


def _sha(text: str | None) -> str | None:
    import hashlib
    return hashlib.sha256(text.encode()).hexdigest() if text else None


def _write_script(action_id: int, kind: str, script: str) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = get_settings().runs_dir / f"action-{action_id}-{kind}-{stamp}.ps1"
    path.write_text(script, encoding="utf-8-sig")  # BOM: Windows PowerShell 5.1 reads UTF-8 correctly
    return path


def _require_controlled(db: Session):
    mode = settings_store.get(db, "remediation_mode")
    if mode != "controlled":
        _err(403, f"Mode « {mode} » : l'exécution est désactivée. Passer en mode « Remédiation contrôlée » dans les paramètres.")


def _summary(res: PSResult) -> dict:
    return {"exit_code": res.exit_code, "duration_ms": res.duration_ms, "timed_out": res.timed_out}


def execute(db: Session, user: User, action_id: int, confirmation: str, ip: str | None) -> RemediationAction:
    _require_controlled(db)
    a = _get_action(db, action_id)
    if confirmation != f"ACTION-{a.id}":
        _err(400, f"Confirmation invalide : saisir exactement ACTION-{a.id}")
    if not a.executable:
        _err(400, "Procédure manuelle : AD Sentinel ne l'exécute pas")
    if a.status != "approved":
        _err(409, f"L'action doit être approuvée (état actuel : {a.status})")
    a.status = "running"
    a.executed_by = user.username
    a.executed_at = datetime.now(timezone.utc)
    db.commit()
    audit.record(db, user.username, "remediation.execute.start", f"action:{a.id}",
                 {"target": a.target_dn or a.target_name, "script_sha256": _sha(a.script)}, ip)
    res = run_file(_write_script(a.id, "remediation", a.script), timeout=get_settings().remediation_timeout_seconds)
    a.output = (res.stdout or "")[-20000:]
    data = res.data if isinstance(res.data, dict) else None
    if res.ok and data is not None:
        a.before_state = data
        a.status = "succeeded" if data.get("compliant") else "partial"
        a.error = None if data.get("compliant") else "Script terminé mais l'état final n'est pas conforme"
    else:
        a.error = res.error or "Échec d'exécution"
        a.status = "failed"
        # Partial modification detection: read-only verification of the current state
        if a.verification_script:
            v = run_file(_write_script(a.id, "post-failure-check", a.verification_script), timeout=120)
            vd = v.data if isinstance(v.data, dict) else None
            a.verification_result = {"after_failure": vd, **_summary(v)}
            if vd and vd.get("compliant"):
                a.status = "partial"
                a.error += " — la vérification indique pourtant que la modification a été appliquée (modification partielle à contrôler)."
    db.commit()
    audit.record(db, user.username, "remediation.execute.end", f"action:{a.id}",
                 {"status": a.status, "error": a.error, "result": data, **_summary(res)}, ip)
    return a


def verify(db: Session, user: User, action_id: int, ip: str | None) -> RemediationAction:
    a = _get_action(db, action_id)
    if not a.verification_script:
        _err(400, "Aucun script de vérification pour cette action")
    if a.status not in EXECUTED_STATES | {"rolled_back"}:
        _err(409, "La vérification s'applique à une action exécutée")
    res = run_file(_write_script(a.id, "verification", a.verification_script), timeout=120)
    data = res.data if isinstance(res.data, dict) else None
    a.verification_result = {"result": data, "error": res.error, "at": datetime.now(timezone.utc).isoformat(), **_summary(res)}
    if a.status != "rolled_back":
        a.status = "verified" if (res.ok and data and data.get("compliant")) else "verification_failed"
    db.commit()
    audit.record(db, user.username, "remediation.verify", f"action:{a.id}", {"status": a.status, "result": data}, ip)
    return a


def rollback(db: Session, user: User, action_id: int, confirmation: str, ip: str | None) -> RemediationAction:
    _require_controlled(db)
    a = _get_action(db, action_id)
    if confirmation != f"ROLLBACK-{a.id}":
        _err(400, f"Confirmation invalide : saisir exactement ROLLBACK-{a.id}")
    if not a.rollback_script:
        _err(400, "Retour arrière techniquement impossible pour cette action")
    if a.status not in EXECUTED_STATES:
        _err(409, f"Retour arrière impossible depuis l'état {a.status}")
    args: list[str] = []
    if "$BeforeStatePath" in a.rollback_script:
        if not a.before_state:
            _err(409, "État initial non capturé : retour arrière impossible")
        state_file = get_settings().runs_dir / f"action-{a.id}-before.json"
        state_file.write_text(json.dumps(a.before_state), encoding="utf-8")
        args = ["-BeforeStatePath", str(state_file)]
    res = run_file(_write_script(a.id, "rollback", a.rollback_script), args, timeout=get_settings().remediation_timeout_seconds)
    a.output = ((a.output or "") + "\n--- rollback ---\n" + (res.stdout or ""))[-20000:]
    a.status = "rolled_back" if res.ok else "rollback_failed"
    a.error = None if res.ok else res.error
    db.commit()
    audit.record(db, user.username, "remediation.rollback", f"action:{a.id}", {"status": a.status, "error": a.error, **_summary(res)}, ip)
    return a


def export_plan_script(plan: RemediationPlan, include_manual: bool = True) -> str:
    """One reviewable .ps1 file. Each action is a separate function, nothing runs unless called."""
    out = [f"# AD Sentinel - plan de remédiation #{plan.id} : {comment_safe(plan.name)}",
           f"# Généré le {datetime.now(timezone.utc):%Y-%m-%d %H:%M:%SZ} - scan #{plan.scan_id}",
           "# Chaque action est encapsulée dans un bloc de script ; aucune n'est exécutée automatiquement.",
           "# Usage : . .\\plan.ps1 ; & $ADSAction_<id>", ""]
    for a in plan.actions:
        if not a.executable and not include_manual:
            continue
        out += [f"# ---- Action {a.id} [{a.status}] risque={a.risk} executable={a.executable} : {comment_safe(a.title)}",
                f"$ADSAction_{a.id} = {{", a.script.replace("#Requires", "# Requires"), "}", ""]
    return "\n".join(out)
