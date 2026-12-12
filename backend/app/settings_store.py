"""Runtime settings stored in database (thresholds, remediation mode...)."""
from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from .engine.base import DEFAULT_THRESHOLDS
from .models import Setting

REMEDIATION_MODES = ("analysis", "assisted", "controlled")

DEFAULTS: dict[str, Any] = {
    "thresholds": DEFAULT_THRESHOLDS,
    "remediation_mode": "analysis",  # safest default: no modification possible
    "four_eyes": True,               # approver must differ from requester
    "collector": {"server": "", "skip_host_checks": False, "modules": []},
    "report_redaction": False,       # mask DN/SID in exported reports
}


def get(db: Session, key: str) -> Any:
    row = db.get(Setting, key)
    if row is None:
        return DEFAULTS[key]
    if isinstance(DEFAULTS.get(key), dict):
        return {**DEFAULTS[key], **(row.value or {})}
    return row.value


def get_all(db: Session) -> dict[str, Any]:
    return {k: get(db, k) for k in DEFAULTS}


def put(db: Session, key: str, value: Any) -> None:
    row = db.get(Setting, key)
    if row is None:
        db.add(Setting(key=key, value=value))
    else:
        row.value = value
    db.commit()
