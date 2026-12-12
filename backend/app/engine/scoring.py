"""Security score (documented in docs/ARCHITECTURE.md §7)."""
from __future__ import annotations

from collections.abc import Iterable
from typing import Any

PENALTY = {"critical": 20, "high": 10, "medium": 4, "low": 1, "info": 0}


def risk_level(score: float, has_critical: bool) -> str:
    if score >= 80:
        level = "low"
    elif score >= 60:
        level = "medium"
    elif score >= 40:
        level = "high"
    else:
        level = "critical"
    if has_critical and level in ("low", "medium"):
        level = "high"
    return level


def compute(results: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """results: dicts with keys status, severity, category, affected_count."""
    results = list(results)
    failed = [r for r in results if r["status"] == "fail"]
    penalty = sum(PENALTY[r["severity"]] for r in failed)
    score = max(0, 100 - penalty)
    counts = {s: sum(1 for r in failed if r["severity"] == s) for s in PENALTY}
    categories: dict[str, dict[str, Any]] = {}
    for r in results:
        c = categories.setdefault(r["category"], {"penalty": 0, "fail": 0, "pass": 0, "not_evaluated": 0,
                                                  "not_implemented": 0, "error": 0})
        c[r["status"]] = c.get(r["status"], 0) + 1
        if r["status"] == "fail":
            c["penalty"] += PENALTY[r["severity"]]
    for c in categories.values():
        c["score"] = max(0, 100 - c.pop("penalty"))
    evaluated = sum(1 for r in results if r["status"] in ("fail", "pass"))
    implemented = sum(1 for r in results if r["status"] != "not_implemented")
    return {
        "score": score,
        "risk_level": risk_level(score, counts["critical"] > 0),
        "counts": counts,
        "failed_checks": len(failed),
        "passed_checks": sum(1 for r in results if r["status"] == "pass"),
        "not_evaluated": sum(1 for r in results if r["status"] == "not_evaluated"),
        "errors": sum(1 for r in results if r["status"] == "error"),
        "not_implemented": sum(1 for r in results if r["status"] == "not_implemented"),
        "affected_objects": sum(r.get("affected_count", 0) for r in failed),
        "coverage": round(100 * evaluated / implemented, 1) if implemented else 0.0,
        "categories": categories,
    }
