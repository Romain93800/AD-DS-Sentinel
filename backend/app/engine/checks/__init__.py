"""Security checks, one module per category (A: accounts ... G: privileged)."""
from __future__ import annotations

from ...collector.snapshot import Computer, User
from ..base import ObjectFinding


def user_obj(u: User, attribute: str | None = None, current=None, recommended=None, **details) -> ObjectFinding:
    return ObjectFinding(name=u.sam, object_type="user", distinguished_name=u.dn, sid=u.sid,
                         attribute=attribute, current_value=current, recommended_value=recommended,
                         details={"enabled": u.enabled, "uac": u.uac, **details})


def computer_obj(c: Computer, attribute: str | None = None, current=None, recommended=None, **details) -> ObjectFinding:
    return ObjectFinding(name=c.name, object_type="computer", distinguished_name=c.dn, sid=c.sid,
                         attribute=attribute, current_value=current, recommended_value=recommended,
                         details={"enabled": c.enabled, "uac": c.uac, "os": c.os, **details})


def fmt_days(d: float | None) -> str:
    return "jamais" if d is None else f"{int(d)} jours"
