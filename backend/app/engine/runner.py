"""Runs every registered check against a snapshot."""
from __future__ import annotations

import logging
import traceback
from dataclasses import asdict
from typing import Any

from ..collector.snapshot import Snapshot
from .base import AnalysisContext, CheckOutcome
from .registry import all_checks
from .scoring import compute

log = logging.getLogger(__name__)


def _jsonable(v: Any) -> Any:
    if v is None or isinstance(v, (str, int, float, bool)):
        return v
    if isinstance(v, (list, tuple, set)):
        return [_jsonable(x) for x in v]
    if isinstance(v, dict):
        return {str(k): _jsonable(x) for k, x in v.items()}
    if hasattr(v, "isoformat"):
        return v.isoformat()
    return str(v)


def run_checks(snapshot: Snapshot, snapshot_sha256: str | None = None,
               settings: dict[str, Any] | None = None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    ctx = AnalysisContext(snapshot, settings)
    results: list[dict[str, Any]] = []
    for cls in all_checks():
        check = cls()
        missing = [m for m in cls.requires if not snapshot.module_ok(m)]
        if not cls.implemented:
            outcome = CheckOutcome("not_implemented", message="Contrôle non implémenté dans cette version.")
        elif missing:
            details = {m: (snapshot.collection[m].error if m in snapshot.collection else "module non collecté")
                       for m in missing}
            outcome = CheckOutcome("not_evaluated",
                                   message="Données de collecte indisponibles : " + ", ".join(missing),
                                   evidence={"missing_modules": details})
        else:
            try:
                outcome = check.evaluate(ctx)
            except Exception as exc:  # a broken check must never break the whole scan
                log.exception("Check %s failed", cls.id)
                outcome = CheckOutcome("error", message=f"Erreur d'exécution du contrôle : {exc}",
                                       evidence={"traceback": traceback.format_exc(limit=5)})
        if outcome.status == "fail" and not outcome.objects:
            # Guard rail: a finding without affected objects is not acceptable
            outcome = CheckOutcome("error", message="Constat sans objet concerné : rejeté par le moteur.")
        evidence = {
            "collection_commands": cls.collection_commands,
            "modules": {m: _jsonable(snapshot.collection[m].model_dump()) for m in cls.requires
                        if m in snapshot.collection},
            "snapshot_sha256": snapshot_sha256,
            "collected_at": _jsonable(snapshot.collector.finished_at or snapshot.collector.started_at),
            "reference_time": ctx.now.isoformat(),
            **_jsonable(outcome.evidence),
        }
        objects = []
        for o in outcome.objects:
            d = asdict(o)
            d["current_value"] = None if o.current_value is None else str(_jsonable(o.current_value))
            d["recommended_value"] = None if o.recommended_value is None else str(_jsonable(o.recommended_value))
            d["details"] = _jsonable(o.details)
            d["domain"] = o.domain or ctx.domain_name
            objects.append(d)
        results.append({
            "check_id": cls.id,
            "title": cls.title,
            "category": cls.category,
            "severity": outcome.severity_override or cls.severity,
            "status": outcome.status,
            "message": outcome.message,
            "affected_count": len(objects),
            "objects": objects,
            "evidence": evidence,
        })
    summary = compute(results)
    summary["inventory"] = snapshot.summary()
    return results, summary
