"""Scan comparison: new, resolved, persistent findings and true regressions."""
from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Finding, Scan


def _index(db: Session, scan_id: int) -> dict[str, Finding]:
    return {f.check_id: f for f in db.scalars(select(Finding).where(Finding.scan_id == scan_id))}


def _obj_keys(f: Finding) -> set[tuple]:
    return {((o.distinguished_name or o.name).lower(), o.attribute or "", o.current_value or "") for o in f.objects}


def compare(db: Session, a: Scan, b: Scan) -> dict[str, Any]:
    """a = older scan, b = newer scan (same domain expected)."""
    fa, fb = _index(db, a.id), _index(db, b.id)
    earlier_fail = set(db.scalars(
        select(Finding.check_id).join(Scan).where(Scan.domain_name == b.domain_name, Scan.created_at < a.created_at,
                                                  Scan.status == "completed", Finding.status == "fail")))
    new, resolved, persistent, regressions = [], [], [], []
    for cid in sorted(set(fa) | set(fb)):
        x, y = fa.get(cid), fb.get(cid)
        xs, ys = (x.status if x else None), (y.status if y else None)
        row = {"check_id": cid, "title": (y or x).title, "severity": (y or x).severity, "category": (y or x).category,
               "before": xs, "after": ys, "before_count": x.affected_count if x else 0, "after_count": y.affected_count if y else 0}
        if ys == "fail" and xs != "fail":
            (regressions if (xs == "pass" and cid in earlier_fail) else new).append(row)
        elif xs == "fail" and ys == "pass":
            resolved.append(row)
        elif xs == "fail" and ys == "fail":
            ka, kb = _obj_keys(x), _obj_keys(y)
            row["objects_added"] = len(kb - ka)
            row["objects_removed"] = len(ka - kb)
            persistent.append(row)
    return {
        "a": {"id": a.id, "created_at": a.created_at.isoformat(), "score": a.score, "risk_level": a.risk_level},
        "b": {"id": b.id, "created_at": b.created_at.isoformat(), "score": b.score, "risk_level": b.risk_level},
        "score_delta": (b.score or 0) - (a.score or 0),
        "same_domain": a.domain_name == b.domain_name,
        "new": new, "resolved": resolved, "persistent": persistent, "regressions": regressions,
    }
