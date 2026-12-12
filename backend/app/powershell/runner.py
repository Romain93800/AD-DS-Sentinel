"""PowerShell execution engine.

* Never builds a command line from user input: scripts are files written by the
  application, executed with ``-NoProfile -NonInteractive -File`` and an argument list
  (no shell). Parameters are passed as separate argv entries.
* Execution policy is NOT bypassed: in environments enforcing ``AllSigned``, the collector
  and generated scripts must be signed (see docs/SECURITY.md).
* Hard timeout, captured stdout/stderr, structured result extracted from a marker line.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..config import get_settings

RESULT_MARKER = "ADS-RESULT:"


@dataclass
class PSResult:
    ok: bool
    exit_code: int | None
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False
    data: Any = None
    error: str | None = None
    command: list[str] = field(default_factory=list)


def find_powershell() -> str | None:
    configured = get_settings().powershell_path
    if configured:
        return configured if Path(configured).exists() or shutil.which(configured) else None
    for candidate in ("pwsh", "powershell.exe", "powershell"):
        path = shutil.which(candidate)
        if path:
            return path
    return None


def engine_status() -> dict[str, Any]:
    exe = find_powershell()
    status: dict[str, Any] = {"available": exe is not None, "executable": exe, "platform": os.name,
                              "windows": os.name == "nt", "version": None, "ad_module": None,
                              "gp_module": None, "domain_joined": None}
    if exe is None:
        status["message"] = ("Aucun moteur PowerShell trouvé. La collecte live nécessite un serveur Windows "
                             "membre du domaine avec le module ActiveDirectory (RSAT). Vous pouvez importer un "
                             "snapshot produit par collector/Invoke-ADSentinelCollector.ps1.")
        return status
    probe = (
        "$r=[ordered]@{version=$PSVersionTable.PSVersion.ToString();"
        "ad=[bool](Get-Module -ListAvailable -Name ActiveDirectory);"
        "gp=[bool](Get-Module -ListAvailable -Name GroupPolicy);"
        "domain=$env:USERDNSDOMAIN};"
        f"'{RESULT_MARKER}'+($r|ConvertTo-Json -Compress)"
    )
    res = run_command_text(probe, timeout=30)
    if res.ok and isinstance(res.data, dict):
        status.update(version=res.data.get("version"), ad_module=res.data.get("ad"),
                      gp_module=res.data.get("gp"), domain_joined=bool(res.data.get("domain")),
                      dns_domain=res.data.get("domain"))
    else:
        status["message"] = res.error or res.stderr[-500:]
    if status.get("ad_module") is False:
        status["message"] = "Module ActiveDirectory absent (installer RSAT-AD-PowerShell)."
    return status


def _extract(stdout: str) -> Any:
    for line in reversed(stdout.splitlines()):
        line = line.strip()
        if line.startswith(RESULT_MARKER):
            try:
                return json.loads(line[len(RESULT_MARKER):])
            except json.JSONDecodeError:
                return None
    return None


def _run(argv: list[str], timeout: int, cwd: Path | None = None) -> PSResult:
    start = time.monotonic()
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, cwd=cwd,
                              encoding="utf-8", errors="replace", shell=False)
    except subprocess.TimeoutExpired as exc:
        def _txt(v):
            return v.decode("utf-8", "replace") if isinstance(v, bytes) else (v or "")
        return PSResult(False, None, _txt(exc.stdout), _txt(exc.stderr),
                        int((time.monotonic() - start) * 1000), timed_out=True,
                        error=f"Délai dépassé ({timeout} s)", command=argv)
    except OSError as exc:
        return PSResult(False, None, "", str(exc), 0, error=f"Impossible de lancer PowerShell : {exc}", command=argv)
    duration = int((time.monotonic() - start) * 1000)
    data = _extract(proc.stdout)
    ok = proc.returncode == 0
    err = None if ok else (proc.stderr.strip()[-2000:] or f"Code retour {proc.returncode}")
    return PSResult(ok, proc.returncode, proc.stdout, proc.stderr, duration, data=data, error=err, command=argv)


def _base(exe: str) -> list[str]:
    return [exe, "-NoProfile", "-NonInteractive", "-NoLogo"]


def run_file(script: Path, args: list[str] | None = None, timeout: int = 600) -> PSResult:
    exe = find_powershell()
    if exe is None:
        return PSResult(False, None, "", "", 0, error="PowerShell indisponible sur ce serveur")
    return _run(_base(exe) + ["-File", str(script)] + list(args or []), timeout)


def run_command_text(command: str, timeout: int = 60) -> PSResult:
    """Run a FIXED, application-defined command (never user input)."""
    exe = find_powershell()
    if exe is None:
        return PSResult(False, None, "", "", 0, error="PowerShell indisponible sur ce serveur")
    return _run(_base(exe) + ["-Command", command], timeout)
