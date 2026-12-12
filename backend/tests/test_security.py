"""PowerShell injection protection, generated scripts, read-only collector, audit chain."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from app.collector.snapshot import Snapshot
from app.engine.base import UAC, AnalysisContext, ObjectFinding
from app.engine.checks._common import remove_group_member_step, uac_step
from app.engine.registry import get_check
from app.engine.runner import run_checks
from app.powershell.literals import UnsafeValue, q

from .builders import vulnerable_lab

COLLECTOR = Path(__file__).resolve().parents[2] / "collector"


# ------------------------------------------------------------------ literals
def test_quote_escapes_single_quotes():
    assert q("CN=O'Brien,OU=Users,DC=lab,DC=local", "dn") == "'CN=O''Brien,OU=Users,DC=lab,DC=local'"


def test_quote_neutralises_statement_injection():
    lit = q("CN=x'; Remove-ADUser -Identity Administrator -Confirm:$false; '", "dn")
    inner = lit[1:-1]
    # every quote inside the literal is doubled: the string can never be terminated early
    assert re.sub("''", "", inner).count("'") == 0


@pytest.mark.parametrize("value", [
    "CN=a\nRemove-Item C:\\ -Recurse,DC=lab",                          # newline
    "CN=a\u2019; whoami; \u2018,DC=lab",                                # unicode quotes treated as ' by PowerShell
    "CN=a\x00,DC=lab",
])
def test_quote_rejects_injection_attempts(value):
    with pytest.raises(UnsafeValue):
        q(value, "dn")


def test_dn_with_escaped_comma_is_accepted_and_inert():
    lit = q(r"CN=Doe\, John,OU=Users,DC=lab,DC=local", "dn")
    assert lit.startswith("'") and lit.endswith("'") and "$" not in lit


@pytest.mark.parametrize("kind,value", [("sid", "S-1-5-21-1-2-3-500; whoami"), ("guid", "not-a-guid"),
                                        ("hostname", "dc01; Stop-Computer"), ("spn", "ldap/dc01 -x")])
def test_other_kinds_reject_garbage(kind, value):
    with pytest.raises(UnsafeValue):
        q(value, kind)


def test_malicious_object_name_cannot_break_out_of_script():
    obj = ObjectFinding(name="evil'$(Stop-Computer)", object_type="user",
                        distinguished_name="CN=evil'$(Stop-Computer),CN=Users,DC=lab,DC=local")
    step = uac_step("T", obj, param="DoesNotRequirePreAuth", value=False, flag=UAC.DONT_REQ_PREAUTH,
                    title="t", risk="low", prerequisites=[], why="w")
    # The DN only appears inside a single-quoted literal with the quote doubled -> no expansion possible
    assert "$Identity = 'CN=evil''$(Stop-Computer),CN=Users,DC=lab,DC=local'" in step.script
    for line in step.script.splitlines():
        if "Stop-Computer" in line and not line.lstrip().startswith(("#", "Target", "Action")):
            assert line.startswith("$Identity = '")


def test_group_removal_step_has_rollback_and_verification():
    step = remove_group_member_step("T", group_dn="CN=Domain Admins,CN=Users,DC=lab,DC=local", group_name="Domain Admins",
                                    member_dn="CN=bob,CN=Users,DC=lab,DC=local", member_name="bob", risk="high",
                                    prerequisites=[], why="w")
    assert "Remove-ADGroupMember" in step.script and "-Confirm:$false" in step.script
    assert "Add-ADGroupMember" in step.rollback_script
    assert "ADS-RESULT:" in step.verification_script


# ------------------------------------------------------------------ every generated remediation
def _generated_steps():
    snap = Snapshot.model_validate(vulnerable_lab())
    ctx = AnalysisContext(snap)
    results, _ = run_checks(snap, "t")
    for r in results:
        if r["status"] != "fail":
            continue
        check = get_check(r["check_id"])()
        for o in r["objects"]:
            obj = ObjectFinding(**{k: o[k] for k in ("name", "object_type", "distinguished_name", "domain", "sid", "attribute",
                                                     "current_value", "recommended_value", "details")})
            yield r["check_id"], obj, check.remediation(obj, ctx)


REAL_CMDLETS = {
    "Set-ADAccountControl", "Get-ADObject", "Disable-ADAccount", "Enable-ADAccount", "Remove-ADGroupMember", "Add-ADGroupMember",
    "Get-ADGroup", "Set-ADObject", "Set-ADUser", "Get-ADUser", "Set-ADAccountPassword", "Read-Host", "Invoke-Command",
    "Get-ItemProperty", "Set-ItemProperty", "Remove-ItemProperty", "Get-SmbServerConfiguration", "Set-SmbServerConfiguration",
    "Get-Service", "Stop-Service", "Set-Service", "Start-Service", "Get-GPPermission", "Set-GPPermission", "Backup-GPO",
    "Remove-GPO", "New-Item", "Join-Path", "Get-ADDefaultDomainPasswordPolicy", "New-ADFineGrainedPasswordPolicy",
    "Add-ADFineGrainedPasswordPolicySubject", "Get-ADDomainController", "Install-WindowsFeature", "Install-ADDSDomainController",
    "Move-ADDirectoryServerOperationMasterRole", "Uninstall-ADDSDomainController", "Get-ADComputer", "Set-ADDomainMode",
    "Set-ADForestMode", "Get-ADTrust", "Get-ADOptionalFeature", "Enable-ADOptionalFeature", "Get-ADReplicationPartnerMetadata",
    "Get-HotFix", "Import-Module", "Update-LapsADSchema", "Set-LapsADComputerSelfPermission", "Find-LapsADExtendedRights",
    "Get-DnsServerZone", "Set-DnsServerPrimaryZone", "ConvertTo-DnsServerPrimaryZone", "Get-ADReplicationSite",
    "Set-ADReplicationSubnet", "Select-String", "Get-ADGroupMember", "New-ADServiceAccount", "Install-ADServiceAccount",
    "Get-ADDomain", "Get-Content", "ConvertFrom-Json", "ConvertTo-Json", "Select-Object", "Where-Object", "ForEach-Object",
    "Sort-Object", "New-Object", "Set-StrictMode", "Get-Acl", "Out-Null", "Get-Credential", "New-KrbtgtKeys", "Remove-ADObject", "Reset-ComputerMachinePassword", "Test-Connection",
    "Get-GPOReport", "New-GPO", "Set-GPRegistryValue", "New-GPLink", "Get-ADOrganizationalUnit", "Set-ADOrganizationalUnit",
    "Get-DnsServerResourceRecord", "Set-ADAccountPassword", "Get-ChildItem", "Format-List",  # Microsoft script (github.com/microsoft/New-KrbtgtKeys.ps1)
   
}


def test_all_generated_remediations_use_known_cmdlets_and_conventions():
    count = 0
    for check_id, obj, step in _generated_steps():
        if step is None:
            continue
        count += 1
        for script in filter(None, (step.script, step.rollback_script, step.verification_script)):
            assert "ADS-RESULT:" in script, check_id
            assert "$ErrorActionPreference = 'Stop'" in script, check_id
            code = re.sub(r"<#.*?#>", "", script, flags=re.S)  # comment blocks are never executed
            code = "\n".join(line for line in code.splitlines() if not line.lstrip().startswith("#"))
            code = re.sub(r"'(?:[^']|'')*'", "''", code)  # single-quoted literals (DN, names) are data, not commands
            used = set(re.findall(r"(?<![\w-])([A-Z][a-z]+-[A-Z][A-Za-z]+)\b", code))
            unknown = used - REAL_CMDLETS
            assert not unknown, f"{check_id}: cmdlets non référencés {unknown}"
        if step.executable:
            assert step.verification_script, f"{check_id}: action exécutable sans vérification"
        assert step.explanation, check_id
    assert count > 60


# ------------------------------------------------------------------ collector is read-only
FORBIDDEN = re.compile(
    r"\b(Set|New|Remove|Add|Enable|Disable|Clear|Rename|Move|Reset|Unlock|Grant|Revoke|Restore|Install|Uninstall|Start|Stop|Restart|Suspend)-"
    r"(AD|GP|Item|Acl|Service|Smb|Dns|Laps|Computer|Process|ScheduledTask|NetFirewall|LocalUser|LocalGroup|Content)\w*"
    r"|\bInvoke-(Expression|WmiMethod|CimMethod|GPUpdate)\b|\biex\b|\.CommitChanges\(|\.SetInfo\(|\.Put\(|\bOut-File\b|\bSet-Content\b",
    re.I)


def test_collector_contains_no_modifying_command():
    files = list(COLLECTOR.rglob("*.ps1"))
    assert len(files) >= 7
    offenders = []
    for f in files:
        for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            code = line.split("#", 1)[0]
            if FORBIDDEN.search(code):
                offenders.append(f"{f.name}:{n}: {line.strip()}")
    assert offenders == []


def test_collector_writes_only_the_snapshot_file():
    writes = [l for f in COLLECTOR.rglob("*.ps1") for l in f.read_text(encoding="utf-8").splitlines()
              if re.search(r"WriteAll(Text|Bytes)|Export-|>>?\s*\$?\w", l.split("#", 1)[0]) and "-match" not in l and "-gt" not in l]
    assert len(writes) == 1 and "$OutputPath" in writes[0]


# Parameters / variables that only exist in PowerShell 6+: scripts must run on Windows PowerShell 5.1.
PS6_ONLY = re.compile(r"-AsHashtable\b|-AsArray\b|-AsByteStream\b|-SkipCertificateCheck\b|ForEach-Object\s+-Parallel\b|"
                      r"-EscapeHandling\b|\bTest-Json\b|\bJoin-String\b|\bGet-Error\b|\$Is(Windows|Linux|MacOS)\b|utf8NoBOM",
                      re.IGNORECASE)


def test_scripts_avoid_powershell_6_only_features():
    collector = Path(__file__).resolve().parents[2] / "collector"
    sources = {str(p): p.read_text(encoding="utf-8-sig") for p in collector.rglob("*.ps1")}
    for check_id, obj, step in _generated_steps():
        steps = [] if step is None else (step if isinstance(step, list) else [step])
        for st in steps:
            for kind in ("script", "rollback_script", "verification_script"):
                if getattr(st, kind):
                    sources[f"{check_id}/{obj.name}/{kind}"] = getattr(st, kind)
    hits = {name: m.group(0) for name, text in sources.items() if (m := PS6_ONLY.search(text))}
    assert not hits, f"Fonctionnalités PowerShell 6+ (incompatibles 5.1) : {hits}"
