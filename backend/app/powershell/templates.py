"""Building blocks for generated remediation / verification / rollback scripts.

Conventions shared by every generated script (consumed by remediation.executor):
* Windows PowerShell 5.1 compatible, ``$ErrorActionPreference = 'Stop'``.
* All AD cmdlets are pinned to the PDC emulator (``-Server $Server``) so that the
  before/after reads hit the DC that received the write.
* The script ends by printing one line ``ADS-RESULT:{json}`` with ``before``, ``after``
  and ``compliant`` keys.
* Rollback scripts that need the state captured at execution time receive it through
  ``-BeforeStatePath`` (a JSON file written by the executor) - data, never code.
"""
from __future__ import annotations

from datetime import datetime, timezone

from .literals import comment_safe

RESULT_LINE = "'ADS-RESULT:' + ($ADS | ConvertTo-Json -Compress -Depth 6)"


def wrap(kind: str, check_id: str, title: str, target: str, body: str, *,
         modules: tuple[str, ...] = ("ActiveDirectory",), needs_before_state: bool = False,
         pin_server: bool = True) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    requires = "".join(f"#Requires -Modules {m}\n" for m in modules)
    param = "param([Parameter(Mandatory = $true)][string]$BeforeStatePath)" if needs_before_state else "param()"
    lines = [
        "#Requires -Version 5.1",
        requires.rstrip("\n"),
        "<#",
        f"  AD Sentinel - {kind} script (generated {stamp})",
        f"  Check  : {comment_safe(check_id)}",
        f"  Action : {comment_safe(title)}",
        f"  Target : {comment_safe(target)}",
        "  Review this script before running it. It only touches the target listed above.",
        "#>",
        "[CmdletBinding()]",
        param,
        "Set-StrictMode -Version 2",
        "$ErrorActionPreference = 'Stop'",
    ]
    lines += [f"Import-Module {m} -ErrorAction Stop" for m in modules]
    if pin_server and "ActiveDirectory" in modules:
        lines.append("$Server = (Get-ADDomain).PDCEmulator")
    lines.append("$ADS = [ordered]@{ before = $null; after = $null; compliant = $null }")
    if needs_before_state:
        lines.append("$Before = Get-Content -Raw -LiteralPath $BeforeStatePath | ConvertFrom-Json")
    lines += [body.strip("\n"), RESULT_LINE, ""]
    return "\n".join(line for line in lines if line != "")
