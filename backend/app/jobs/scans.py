"""Scan jobs: live collection through PowerShell, or analysis of an imported snapshot."""
from __future__ import annotations

import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .. import settings_store
from ..collector.importer import SnapshotError, parse_snapshot, store_snapshot
from ..collector.snapshot import Snapshot
from ..config import get_settings
from ..db import get_sessionmaker
from ..engine.runner import run_checks
from ..models import AffectedObject, Finding, Scan, utcnow
from ..powershell.literals import is_valid
from ..powershell.runner import run_file
from ..security import audit

log = logging.getLogger(__name__)
_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="scan")
_running: set[int] = set()
_lock = threading.Lock()

MODULES = ("domain", "password_policy", "domain_controllers", "users", "computers", "service_accounts",
           "privileged_groups", "trusts", "ous", "gpos", "gpo_settings", "gpp", "acls", "adcs", "sites", "replication", "dns", "dns_acls", "file_acls")


def analyse_and_persist(db, scan: Scan, snap: Snapshot, sha256: str) -> None:
    thresholds = settings_store.get(db, "thresholds")
    results, summary = run_checks(snap, sha256, thresholds)
    scan.domain_name = snap.domain.dns_root
    scan.forest_name = snap.domain.forest
    scan.collected_at = (snap.collector.finished_at or snap.collector.started_at).isoformat()
    scan.collector_version = snap.collector.version
    scan.collection_status = {k: v.model_dump() for k, v in snap.collection.items()}
    scan.score = summary["score"]
    scan.risk_level = summary["risk_level"]
    scan.summary = summary
    for r in results:
        f = Finding(check_id=r["check_id"], status=r["status"], severity=r["severity"], category=r["category"],
                    title=r["title"], affected_count=r["affected_count"], message=r["message"], evidence=r["evidence"])
        for o in r["objects"]:
            f.objects.append(AffectedObject(
                name=str(o["name"])[:255], object_type=o["object_type"], distinguished_name=o["distinguished_name"],
                domain=o["domain"], sid=o["sid"], attribute=o["attribute"], current_value=o["current_value"],
                recommended_value=o["recommended_value"], details=o["details"]))
        scan.findings.append(f)
    scan.status = "completed"
    scan.finished_at = utcnow()


def import_snapshot(db, raw: bytes, username: str, label: str | None, ip: str | None) -> Scan:
    snap, sha = parse_snapshot(raw)  # raises SnapshotError
    path = store_snapshot(raw, sha)
    scan = Scan(started_by=username, source="import", status="running", label=label,
                snapshot_path=str(path), snapshot_sha256=sha)
    db.add(scan)
    db.commit()
    try:
        analyse_and_persist(db, scan, snap, sha)
    except Exception as exc:  # pragma: no cover - defensive
        log.exception("analysis failed")
        scan.status, scan.error = "failed", str(exc)
    db.commit()
    audit.record(db, username, "scan.import", f"scan:{scan.id}",
                 {"sha256": sha, "domain": scan.domain_name, "status": scan.status, "score": scan.score}, ip)
    return scan


def start_live_scan(db, username: str, label: str | None, ip: str | None) -> Scan:
    opts = settings_store.get(db, "collector")
    scan = Scan(started_by=username, source="live", status="pending", label=label)
    db.add(scan)
    db.commit()
    audit.record(db, username, "scan.start", f"scan:{scan.id}", {"options": opts}, ip)
    _pool.submit(_run_live, scan.id, opts)
    return scan


def _collector_args(output: Path, opts: dict) -> list[str]:
    args = ["-OutputPath", str(output)]
    server = (opts.get("server") or "").strip()
    if server:
        if not is_valid(server, "hostname"):
            raise ValueError("Nom de serveur invalide dans les paramètres du collecteur")
        args += ["-Server", server]
    modules = [m for m in (opts.get("modules") or []) if m in MODULES]
    if modules:
        args += ["-Modules", ",".join(modules)]
    if opts.get("skip_host_checks"):
        args.append("-SkipHostChecks")
    return args


def _run_live(scan_id: int, opts: dict) -> None:
    with _lock:
        _running.add(scan_id)
    s = get_settings()
    db = get_sessionmaker()()
    log_text = None
    try:
        scan = db.get(Scan, scan_id)
        scan.status = "running"
        db.commit()
        output = s.runs_dir / f"snapshot-scan-{scan_id}.json"
        script = s.collector_dir / "Invoke-ADSentinelCollector.ps1"
        res = run_file(script, _collector_args(output, opts), timeout=s.collector_timeout_seconds)
        log_text = (res.stdout[-20000:] + ("\n--- stderr ---\n" + res.stderr[-10000:] if res.stderr else ""))
        scan.log = log_text
        if not output.exists():
            raise RuntimeError(res.error or "Le collecteur n'a produit aucun snapshot")
        raw = output.read_bytes()
        snap, sha = parse_snapshot(raw)
        scan.snapshot_path = str(store_snapshot(raw, sha))
        scan.snapshot_sha256 = sha
        output.unlink(missing_ok=True)
        analyse_and_persist(db, scan, snap, sha)
        db.commit()
        audit.record(db, "system", "scan.completed", f"scan:{scan_id}", {"score": scan.score, "sha256": sha})
    except (SnapshotError, Exception) as exc:
        log.exception("live scan %s failed", scan_id)
        db.rollback()
        scan = db.get(Scan, scan_id)
        scan.status, scan.error, scan.finished_at = "failed", str(exc), utcnow()
        scan.log = log_text
        db.commit()
        audit.record(db, "system", "scan.failed", f"scan:{scan_id}", {"error": str(exc)})
    finally:
        db.close()
        with _lock:
            _running.discard(scan_id)
