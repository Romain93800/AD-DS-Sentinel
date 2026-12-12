"""Hash-chained audit journal.

Each entry stores ``hash = sha256(prev_hash || canonical_json(entry))`` so that any
modification or deletion of a past entry is detectable with :func:`verify_chain`.
"""
from __future__ import annotations

import hashlib
import json
import threading
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import AuditLog, utcnow

GENESIS = "0" * 64
_lock = threading.Lock()


def _digest(prev_hash: str, ts: str, username: str, action: str, target: str | None, details: dict) -> str:
    canonical = json.dumps(
        {"ts": ts, "user": username, "action": action, "target": target, "details": details},
        sort_keys=True, separators=(",", ":"), default=str,
    )
    return hashlib.sha256((prev_hash + canonical).encode()).hexdigest()


def record(db: Session, username: str, action: str, target: str | None = None,
           details: dict[str, Any] | None = None, source_ip: str | None = None) -> AuditLog:
    details = json.loads(json.dumps(details or {}, default=str))
    with _lock:
        last = db.scalar(select(AuditLog).order_by(AuditLog.id.desc()).limit(1))
        prev = last.hash if last else GENESIS
        ts = utcnow()
        entry = AuditLog(ts=ts, username=username, action=action, target=target, details=details,
                         source_ip=source_ip, prev_hash=prev,
                         hash=_digest(prev, ts.isoformat(), username, action, target, details))
        db.add(entry)
        db.commit()
    return entry


def verify_chain(db: Session) -> tuple[bool, int | None]:
    """Return (ok, first_broken_id)."""
    prev = GENESIS
    for e in db.scalars(select(AuditLog).order_by(AuditLog.id)):
        ts = e.ts if e.ts.tzinfo else e.ts.replace(tzinfo=__import__("datetime").timezone.utc)
        if e.prev_hash != prev or e.hash != _digest(prev, ts.isoformat(), e.username, e.action, e.target, e.details):
            return False, e.id
        prev = e.hash
    return True, None
