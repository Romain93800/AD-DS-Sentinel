"""Read side: dashboard, checks catalogue, scans, findings, affected objects, discovery, comparison."""
from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..collector.importer import SnapshotError, load_snapshot
from ..config import get_settings
from ..db import get_db
from ..engine.base import CATEGORIES, SEVERITY_ORDER, AnalysisContext
from ..engine.registry import all_checks, get_check
from ..jobs import scans as jobs
from ..models import AffectedObject, Finding, RemediationAction, RemediationPlan, Scan
from ..powershell.runner import find_powershell
from ..reports.compare import compare
from ..security.rbac import require
from .auth import client_ip

router = APIRouter(prefix="/api", tags=["analysis"])


def scan_out(s: Scan, full: bool = False) -> dict:
    d = {"id": s.id, "created_at": s.created_at.isoformat(), "finished_at": s.finished_at.isoformat() if s.finished_at else None,
         "started_by": s.started_by, "source": s.source, "status": s.status, "label": s.label, "domain": s.domain_name,
         "forest": s.forest_name, "collected_at": s.collected_at, "score": s.score, "risk_level": s.risk_level,
         "counts": (s.summary or {}).get("counts"), "affected_objects": (s.summary or {}).get("affected_objects"),
         "coverage": (s.summary or {}).get("coverage"), "error": s.error, "sha256": s.snapshot_sha256}
    if full:
        d.update(summary=s.summary, collection_status=s.collection_status, collector_version=s.collector_version, log=s.log)
    return d


def finding_out(f: Finding, with_objects: bool = False) -> dict:
    d = {"id": f.id, "scan_id": f.scan_id, "check_id": f.check_id, "status": f.status, "severity": f.severity,
         "category": f.category, "category_label": CATEGORIES.get(f.category, f.category), "title": f.title,
         "affected_count": f.affected_count, "message": f.message}
    if with_objects:
        cls = get_check(f.check_id)
        d["check"] = cls.metadata() if cls else None
        d["evidence"] = f.evidence
        d["objects"] = [object_out(o) for o in f.objects]
    return d


def object_out(o: AffectedObject) -> dict:
    return {"id": o.id, "finding_id": o.finding_id, "name": o.name, "object_type": o.object_type,
            "distinguished_name": o.distinguished_name, "domain": o.domain, "sid": o.sid, "attribute": o.attribute,
            "current_value": o.current_value, "recommended_value": o.recommended_value, "details": o.details}


def _latest(db: Session) -> Scan | None:
    return db.scalar(select(Scan).where(Scan.status == "completed").order_by(Scan.created_at.desc()).limit(1))


def _resolve_scan(db: Session, scan_id: int | None) -> Scan:
    scan = db.get(Scan, scan_id) if scan_id else _latest(db)
    if scan is None:
        raise HTTPException(404, "Aucun audit terminé")
    return scan


@router.get("/dashboard")
def dashboard(db: Session = Depends(get_db), _=Depends(require("read"))):
    scan = _latest(db)
    history = [{"id": s.id, "date": s.created_at.isoformat(), "score": s.score, "domain": s.domain_name,
                "counts": (s.summary or {}).get("counts")}
               for s in db.scalars(select(Scan).where(Scan.status == "completed").order_by(Scan.created_at).limit(200))]
    actions = db.execute(select(RemediationAction.status, func.count()).group_by(RemediationAction.status)).all()
    remediation = {st: n for st, n in actions}
    if scan is None:
        return {"scan": None, "history": history, "remediation": remediation,
                "powershell_available": find_powershell() is not None}
    fails = list(db.scalars(select(Finding).where(Finding.scan_id == scan.id, Finding.status == "fail")))
    fails.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], -f.affected_count))
    by_cat: dict[str, dict[str, int]] = {}
    for f in fails:
        c = by_cat.setdefault(f.category, {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0})
        c[f.severity] += 1
    pending = db.scalar(select(func.count(RemediationAction.id)).join(RemediationPlan)
                        .where(RemediationPlan.scan_id == scan.id, RemediationAction.status.in_(("pending", "approved"))))
    open_findings_without_plan = sum(1 for f in fails)
    return {
        "scan": scan_out(scan, full=True),
        "top_risks": [finding_out(f) for f in fails[:10]],
        "by_category": [{"category": k, "label": CATEGORIES.get(k, k), **v} for k, v in by_cat.items()],
        "history": history,
        "remediation": remediation,
        "pending_actions": pending,
        "open_findings": open_findings_without_plan,
        "done_actions": sum(n for st, n in remediation.items() if st in ("succeeded", "verified")),
        "powershell_available": find_powershell() is not None,
    }


@router.get("/checks")
def checks_catalogue(scan_id: int | None = None, db: Session = Depends(get_db), _=Depends(require("read"))):
    status = {}
    scan = db.get(Scan, scan_id) if scan_id else _latest(db)
    if scan:
        status = {f.check_id: {"status": f.status, "finding_id": f.id, "affected_count": f.affected_count,
                               "severity": f.severity, "message": f.message}
                  for f in db.scalars(select(Finding).where(Finding.scan_id == scan.id))}
    return {"scan_id": scan.id if scan else None,
            "checks": [{**c.metadata(), "result": status.get(c.id)} for c in all_checks()]}


@router.get("/scans")
def list_scans(db: Session = Depends(get_db), _=Depends(require("read"))):
    return [scan_out(s) for s in db.scalars(select(Scan).order_by(Scan.created_at.desc()).limit(500))]


@router.get("/scans/compare")
def compare_scans(a: int, b: int, db: Session = Depends(get_db), _=Depends(require("read"))):
    sa, sb = db.get(Scan, a), db.get(Scan, b)
    if not sa or not sb or sa.status != "completed" or sb.status != "completed":
        raise HTTPException(404, "Scans introuvables ou incomplets")
    if sa.created_at > sb.created_at:
        sa, sb = sb, sa
    return compare(db, sa, sb)


@router.get("/scans/{scan_id}")
def get_scan(scan_id: int, db: Session = Depends(get_db), _=Depends(require("read"))):
    s = db.get(Scan, scan_id)
    if s is None:
        raise HTTPException(404, "Scan introuvable")
    return scan_out(s, full=True)


@router.post("/scans")
def start_scan(request: Request, label: str | None = None, db: Session = Depends(get_db), user=Depends(require("scan.run"))):
    if find_powershell() is None:
        raise HTTPException(503, "Moteur PowerShell indisponible sur ce serveur : utilisez l'import d'un snapshot collecté "
                                 "avec collector/Invoke-ADSentinelCollector.ps1.")
    try:
        scan = jobs.start_live_scan(db, user.username, label, client_ip(request))
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    return scan_out(scan)


@router.post("/scans/import")
async def import_scan(request: Request, file: UploadFile = File(...), label: str | None = Form(None),
                      db: Session = Depends(get_db), user=Depends(require("scan.run"))):
    raw = await file.read(get_settings().max_snapshot_bytes + 1)
    try:
        scan = jobs.import_snapshot(db, raw, user.username, label, client_ip(request))
    except SnapshotError as exc:
        raise HTTPException(422, str(exc))
    return scan_out(scan)


@router.delete("/scans/{scan_id}")
def delete_scan(scan_id: int, request: Request, db: Session = Depends(get_db), user=Depends(require("settings.manage"))):
    s = db.get(Scan, scan_id)
    if s is None:
        raise HTTPException(404, "Scan introuvable")
    if db.scalar(select(func.count(RemediationPlan.id)).where(RemediationPlan.scan_id == scan_id)):
        raise HTTPException(409, "Des plans de remédiation référencent ce scan : suppression refusée (traçabilité)")
    db.delete(s)
    db.commit()
    from ..security import audit
    audit.record(db, user.username, "scan.delete", f"scan:{scan_id}", {}, client_ip(request))
    return {"ok": True}


@router.get("/findings")
def list_findings(scan_id: int | None = None, status: str | None = "fail", severity: str | None = None,
                  category: str | None = None, db: Session = Depends(get_db), _=Depends(require("read"))):
    scan = _resolve_scan(db, scan_id)
    q = select(Finding).where(Finding.scan_id == scan.id)
    if status:
        q = q.where(Finding.status == status)
    if severity:
        q = q.where(Finding.severity == severity)
    if category:
        q = q.where(Finding.category == category)
    rows = list(db.scalars(q))
    rows.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), -f.affected_count, f.check_id))
    return {"scan": scan_out(scan), "findings": [finding_out(f) for f in rows]}


@router.get("/findings/{finding_id}")
def get_finding(finding_id: int, db: Session = Depends(get_db), _=Depends(require("read"))):
    f = db.get(Finding, finding_id)
    if f is None:
        raise HTTPException(404, "Constat introuvable")
    d = finding_out(f, with_objects=True)
    d["actions"] = [{"id": a.id, "plan_id": a.plan_id, "status": a.status, "target_name": a.target_name, "title": a.title}
                    for a in db.scalars(select(RemediationAction).where(RemediationAction.finding_id == f.id))]
    return d


@router.get("/objects")
def list_objects(scan_id: int | None = None, object_type: str | None = None, search: str | None = None,
                 severity: str | None = None, limit: int = Query(500, le=5000), offset: int = 0,
                 db: Session = Depends(get_db), _=Depends(require("read"))):
    scan = _resolve_scan(db, scan_id)
    q = (select(AffectedObject, Finding).join(Finding)
         .where(Finding.scan_id == scan.id, Finding.status == "fail"))
    if object_type:
        q = q.where(AffectedObject.object_type == object_type)
    if severity:
        q = q.where(Finding.severity == severity)
    if search:
        like = f"%{search}%"
        q = q.where(AffectedObject.name.ilike(like) | AffectedObject.distinguished_name.ilike(like))
    total = db.scalar(select(func.count()).select_from(q.subquery()))
    rows = db.execute(q.order_by(AffectedObject.name).limit(limit).offset(offset)).all()
    types = [t for (t,) in db.execute(select(AffectedObject.object_type).join(Finding)
                                      .where(Finding.scan_id == scan.id, Finding.status == "fail").distinct())]
    return {"total": total, "types": sorted(types),
            "objects": [{**object_out(o), "check_id": f.check_id, "check_title": f.title, "severity": f.severity}
                        for o, f in rows]}


@router.get("/discovery")
def discovery(scan_id: int | None = None, db: Session = Depends(get_db), _=Depends(require("read"))):
    scan = _resolve_scan(db, scan_id)
    snap = load_snapshot(scan.snapshot_path)
    ctx = AnalysisContext(snap)
    inactive = sum(1 for u in snap.users if u.enabled and (ctx.days_since(u.last_logon) or 0) > 90)
    return {
        "scan": scan_out(scan),
        "collector": snap.collector.model_dump(mode="json"),
        "collection": {k: v.model_dump() for k, v in snap.collection.items()},
        "domain": snap.domain.model_dump(mode="json") if snap.domain else None,
        "password_policy": snap.password_policy.model_dump() if snap.password_policy else None,
        "fine_grained_policies": [p.model_dump() for p in snap.fine_grained_policies],
        "domain_controllers": [dc.model_dump(mode="json") for dc in snap.domain_controllers],
        "trusts": [t.model_dump() for t in snap.trusts],
        "sites": [s.model_dump() for s in snap.sites],
        "subnets": [s.model_dump() for s in snap.subnets],
        "privileged_groups": [{"key": g.key, "name": g.name, "dn": g.dn, "direct": len(g.direct_members),
                               "effective": len(g.effective_members),
                               "members": [m.model_dump() for m in g.effective_members[:200]]} for g in snap.privileged_groups],
        "gpos": [{"id": g.id, "name": g.name, "status": g.status, "links": len(g.links),
                  "modified": g.modified.isoformat() if g.modified else None} for g in snap.gpos],
        "ous": len(snap.ous),
        "stats": {**snap.summary(),
                  "users_disabled": sum(1 for u in snap.users if not u.enabled),
                  "users_inactive_90d": inactive,
                  "users_password_never_expires": sum(1 for u in snap.users if u.enabled and u.uac & 0x10000),
                  "users_with_spn": sum(1 for u in snap.users if u.enabled and u.spns),
                  "admin_count": sum(1 for u in snap.users if u.admin_count == 1)},
    }
