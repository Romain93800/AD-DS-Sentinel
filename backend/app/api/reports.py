from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from .. import settings_store
from ..db import get_db
from ..models import Scan
from ..reports.generator import build_model, render_csv, render_html, render_json
from ..security import audit
from ..security.rbac import require
from .auth import client_ip

router = APIRouter(prefix="/api/reports", tags=["reports"])

KINDS = {
    "technical": ("text/html; charset=utf-8", "html"),
    "executive": ("text/html; charset=utf-8", "html"),
    "json": ("application/json; charset=utf-8", "json"),
    "csv": ("text/csv; charset=utf-8", "csv"),
}


@router.get("/{scan_id}/{kind}")
def report(scan_id: int, kind: Literal["technical", "executive", "json", "csv"], request: Request,
           redact: bool | None = None, db: Session = Depends(get_db), user=Depends(require("report.export"))):
    scan = db.get(Scan, scan_id)
    if scan is None or scan.status != "completed":
        raise HTTPException(404, "Scan introuvable ou incomplet")
    redact = settings_store.get(db, "report_redaction") if redact is None else redact
    model = build_model(db, scan, redact=redact)
    if kind in ("technical", "executive"):
        body = render_html(model, executive=kind == "executive")
    elif kind == "json":
        body = render_json(model)
    else:
        body = render_csv(model)
    media, ext = KINDS[kind]
    audit.record(db, user.username, "report.export", f"scan:{scan_id}", {"kind": kind, "redacted": redact}, client_ip(request))
    name = f"adsentinel-{(scan.domain_name or 'domaine').replace('.', '_')}-scan{scan.id}-{kind}.{ext}"
    return Response(body, media_type=media, headers={"Content-Disposition": f'attachment; filename="{name}"',
                                                     "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"})
