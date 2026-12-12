"""PowerShell syntax validation of the collector and of every generated script.

Uses the PowerShell parser ([System.Management.Automation.Language.Parser]::ParseFile): nothing is executed.
Also rejects PowerShell 7-only syntax, since everything must run on Windows PowerShell 5.1.
Skipped when no PowerShell is available. Lookup order: $ADS_TEST_PWSH, <project>/.tools/pwsh/pwsh, pwsh on PATH.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.remediation.service import export_plan_script

from .test_security import _generated_steps

PROJECT = Path(__file__).resolve().parents[2]
PARSER = Path(__file__).parent / "tools" / "Test-PSSyntax.ps1"


def _find_pwsh() -> str | None:
    for cand in (os.environ.get("ADS_TEST_PWSH"), str(PROJECT / ".tools" / "pwsh" / "pwsh"), shutil.which("pwsh")):
        if cand and Path(cand).is_file() and os.access(cand, os.X_OK):
            return cand
    return None


PWSH = _find_pwsh()
pytestmark = pytest.mark.skipif(PWSH is None, reason="PowerShell introuvable : analyse syntaxique ignorée")


def _parse(files: list[Path]) -> dict[str, list[dict]]:
    out = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-File", str(PARSER), *map(str, files)],
                         capture_output=True, text=True, timeout=300, check=True)
    return {r["file"]: r["errors"] + r["ps7"] for r in json.loads(out.stdout)}


def _assert_clean(results: dict[str, list[dict]]):
    bad = {f: e for f, e in results.items() if e}
    assert not bad, "Erreurs de syntaxe PowerShell (ou syntaxe PS 7 incompatible 5.1) :\n" + "\n".join(
        f"{Path(f).name}: ligne {e['line']}: {e['message']} -> {e['text'][:120]!r}" for f, errs in bad.items() for e in errs)


def test_collector_scripts_parse():
    files = [PROJECT / "collector" / "Invoke-ADSentinelCollector.ps1", *sorted((PROJECT / "collector" / "modules").glob("*.ps1"))]
    results = _parse(files)
    assert len(results) == len(files)
    _assert_clean(results)


def test_every_generated_script_parses(tmp_path: Path):
    files: list[Path] = []
    actions = []
    for i, (check_id, _obj, result) in enumerate(_generated_steps()):
        steps = [] if result is None else (result if isinstance(result, list) else [result])
        for j, step in enumerate(steps):
            for kind in ("script", "rollback_script", "verification_script"):
                body = getattr(step, kind)
                if body:
                    p = tmp_path / f"{check_id}_{i}_{j}_{kind}.ps1"
                    p.write_text(body, encoding="utf-8-sig")
                    files.append(p)
            actions.append(SimpleNamespace(id=len(actions) + 1, status="pending", risk=step.risk, executable=step.executable,
                                           title=step.title, script=step.script))
    assert len(files) > 100, "le laboratoire vulnérable devrait générer de nombreux scripts"

    # The exported plan wraps every action in a script block: it must parse as one file too.
    plan = SimpleNamespace(id=1, name="Plan de test <#'\"", scan_id=1, actions=actions)
    export = tmp_path / "plan_export.ps1"
    export.write_text(export_plan_script(plan), encoding="utf-8-sig")
    files.append(export)

    results = _parse(files)
    assert len(results) == len(files)
    _assert_clean(results)


def test_parser_flags_errors_and_ps7_only_syntax(tmp_path: Path):
    """Guard against a silently permissive checker."""
    broken = tmp_path / "broken.ps1"
    broken.write_text("function f {\n  if ($x -eq 1 {\n}\n", encoding="utf-8")
    ps7 = tmp_path / "ps7.ps1"
    ps7.write_text("$a = $b ?? 1\n$c = $true ? 1 : 2\nGet-Date && Get-Date\n$d = ${e}?.Name\n", encoding="utf-8")
    ok = tmp_path / "ok.ps1"
    ok.write_text("$a = if ($b) { $b } else { 1 }\n", encoding="utf-8")
    r = _parse([broken, ps7, ok])
    assert r[str(broken)]
    assert len(r[str(ps7)]) >= 4
    assert r[str(ok)] == []
