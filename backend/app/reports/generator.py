"""Report generation: technical HTML, executive HTML, JSON, CSV.

PDF: the HTML reports carry print stylesheets (« Imprimer > PDF »); native PDF generation is planned (phase 6).
Redaction (setting ``report_redaction``) masks DN and SID values in exports.
"""
from __future__ import annotations

import csv
import io
import json
import re
from typing import Any

from jinja2 import Environment, PackageLoader, select_autoescape
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..engine.base import SEVERITY_ORDER
from ..engine.registry import get_check
from ..models import Finding, RemediationAction, RemediationPlan, Scan
from .compare import compare

_env = Environment(loader=PackageLoader("app.reports", "templates"), autoescape=select_autoescape(["html"]))
_SID = re.compile(r"S-1-\d+(-\d+)+")
_DC = re.compile(r"((?:CN|OU)=)[^,]+", re.I)


def _redact(value: Any) -> Any:
    if isinstance(value, str):
        return _DC.sub(r"\1•••", _SID.sub("S-1-•••", value))
    if isinstance(value, list):
        return [_redact(v) for v in value]
    if isinstance(value, dict):
        return {k: _redact(v) for k, v in value.items()}
    return value


def build_model(db: Session, scan: Scan, redact: bool = False) -> dict[str, Any]:
    findings = list(db.scalars(select(Finding).where(Finding.scan_id == scan.id)))
    findings.sort(key=lambda f: (f.status != "fail", -SEVERITY_ORDER.get(f.severity, 0), f.check_id))
    prev = db.scalar(select(Scan).where(Scan.domain_name == scan.domain_name, Scan.status == "completed",
                                        Scan.created_at < scan.created_at).order_by(Scan.created_at.desc()).limit(1))
    actions = list(db.scalars(select(RemediationAction).join(RemediationPlan).where(RemediationPlan.scan_id == scan.id)))
    items = []
    for f in findings:
        meta = get_check(f.check_id).metadata() if get_check(f.check_id) else {}
        items.append({
            "check_id": f.check_id, "title": f.title, "status": f.status, "severity": f.severity, "category": f.category,
            "category_label": meta.get("category_label", f.category), "message": f.message, "affected_count": f.affected_count,
            "description": meta.get("description"), "technical_details": meta.get("technical_details"),
            "risk": meta.get("risk"), "business_risk": meta.get("business_risk"),
            "recommendation": meta.get("recommendation"), "references": meta.get("references", []),
            "evidence": {k: v for k, v in (f.evidence or {}).items() if k not in ("traceback",)},
            "objects": [{"name": o.name, "type": o.object_type, "dn": o.distinguished_name, "domain": o.domain,
                         "sid": o.sid, "attribute": o.attribute, "current": o.current_value,
                         "recommended": o.recommended_value} for o in f.objects],
        })
    model = {
        "scan": {"id": scan.id, "created_at": scan.created_at.isoformat(), "collected_at": scan.collected_at,
                 "domain": scan.domain_name, "forest": scan.forest_name, "source": scan.source,
                 "started_by": scan.started_by, "score": scan.score, "risk_level": scan.risk_level,
                 "sha256": scan.snapshot_sha256, "collector_version": scan.collector_version,
                 "collection_status": scan.collection_status, "summary": scan.summary},
        "findings": items,
        "remediation": [{"id": a.id, "check_id": a.check_id, "title": a.title, "status": a.status, "risk": a.risk,
                         "approved_by": a.approved_by, "executed_by": a.executed_by,
                         "executed_at": a.executed_at.isoformat() if a.executed_at else None} for a in actions],
        "comparison": compare(db, prev, scan) if prev else None,
        "redacted": redact,
    }
    return _redact(model) if redact else model


def render_html(model: dict[str, Any], executive: bool = False) -> str:
    return _env.get_template("executive.html" if executive else "technical.html").render(m=model)


def render_json(model: dict[str, Any]) -> str:
    return json.dumps(model, ensure_ascii=False, indent=2, default=str)


def render_csv(model: dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";", quoting=csv.QUOTE_MINIMAL)
    w.writerow(["check_id", "titre", "statut", "criticite", "categorie", "objet", "type", "distinguished_name", "domaine",
                "attribut", "valeur_actuelle", "valeur_recommandee"])
    for f in model["findings"]:
        if f["status"] != "fail":
            continue
        for o in f["objects"]:
            row = [f["check_id"], f["title"], f["status"], f["severity"], f["category_label"], o["name"], o["type"], o["dn"],
                   o["domain"], o["attribute"], o["current"], o["recommended"]]
            # CSV/formula injection protection (Excel)
            w.writerow([("'" + str(v)) if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r") else v for v in row])
    return "﻿" + buf.getvalue()
