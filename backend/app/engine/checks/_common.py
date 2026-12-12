"""Remediation builders shared by several checks. All values go through ``q()``."""
from __future__ import annotations

from ...powershell.literals import q
from ...powershell.templates import wrap
from ..base import UAC, ObjectFinding, RemediationStep, Severity

REF = {
    "uac": {"title": "userAccountControl flags (Microsoft Learn)",
            "url": "https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties"},
    "privileged": {"title": "Securing privileged access - Active Directory (Microsoft Learn)",
                   "url": "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/implementing-least-privilege-administrative-models"},
    "protected_users": {"title": "Protected Users security group (Microsoft Learn)",
                        "url": "https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/protected-users-security-group"},
    "delegation": {"title": "Kerberos constrained delegation overview (Microsoft Learn)",
                   "url": "https://learn.microsoft.com/windows-server/security/kerberos/kerberos-constrained-delegation-overview"},
    "ldap_signing": {"title": "LDAP signing and channel binding requirements (Microsoft Learn)",
                     "url": "https://learn.microsoft.com/troubleshoot/windows-server/active-directory/enable-ldap-signing-in-windows-server"},
    "cbt": {"title": "ADV190023 - LDAP channel binding and signing (Microsoft)",
            "url": "https://msrc.microsoft.com/update-guide/vulnerability/ADV190023"},
    "ntlm": {"title": "Network security: LAN Manager authentication level (Microsoft Learn)",
             "url": "https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level"},
    "smb1": {"title": "How to detect, enable and disable SMBv1 (Microsoft Learn)",
             "url": "https://learn.microsoft.com/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3"},
    "smb_signing": {"title": "Overview of SMB signing (Microsoft Learn)",
                    "url": "https://learn.microsoft.com/troubleshoot/windows-server/networking/overview-server-message-block-signing"},
    "spooler": {"title": "Print Spooler on domain controllers - security guidance (Microsoft Learn)",
                "url": "https://learn.microsoft.com/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server"},
    "gpp": {"title": "MS14-025: Group Policy Preferences passwords (Microsoft)",
            "url": "https://learn.microsoft.com/security-updates/securitybulletins/2014/ms14-025"},
    "krbtgt": {"title": "AD Forest Recovery - Resetting the krbtgt password (Microsoft Learn)",
               "url": "https://learn.microsoft.com/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-resetting-the-krbtgt-password"},
    "laps": {"title": "Windows LAPS overview (Microsoft Learn)",
             "url": "https://learn.microsoft.com/windows-server/identity/laps/laps-overview"},
    "maq": {"title": "ms-DS-MachineAccountQuota attribute (Microsoft Learn)",
            "url": "https://learn.microsoft.com/windows/win32/adschema/a-ms-ds-machineaccountquota"},
    "dcsync": {"title": "Replicating Directory Changes All extended right (Microsoft Learn)",
               "url": "https://learn.microsoft.com/windows/win32/adschema/r-ds-replication-get-changes-all"},
    "adminsdholder": {"title": "Appendix C - Protected accounts and groups / AdminSDHolder (Microsoft Learn)",
                      "url": "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory"},
    "lifecycle": {"title": "Windows Server lifecycle (Microsoft Learn)",
                  "url": "https://learn.microsoft.com/lifecycle/products/?products=windows-server"},
    "frs": {"title": "Migrate SYSVOL replication from FRS to DFSR (Microsoft Learn)",
            "url": "https://learn.microsoft.com/windows-server/storage/dfs-replication/migrate-sysvol-to-dfsr"},
    "sid_filtering": {"title": "Security considerations for trusts (Microsoft Learn)",
                      "url": "https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2003/cc755321(v=ws.10)"},
    "recycle_bin": {"title": "AD Recycle Bin step-by-step (Microsoft Learn)",
                    "url": "https://learn.microsoft.com/windows-server/identity/ad-ds/get-started/adac/active-directory-recycle-bin"},
    "password_policy": {"title": "Password policy recommendations (Microsoft Learn)",
                        "url": "https://learn.microsoft.com/microsoft-365/admin/misc/password-policy-recommendations"},
    "fgpp": {"title": "Fine-grained password policies (Microsoft Learn)",
             "url": "https://learn.microsoft.com/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-#fine_grained_pswd_policy_mgmt"},
    "dns_secure": {"title": "Set-DnsServerPrimaryZone -DynamicUpdate (Microsoft Learn)",
                   "url": "https://learn.microsoft.com/powershell/module/dnsserver/set-dnsserverprimaryzone"},
    "anonymous_ldap": {"title": "dSHeuristics attribute (Microsoft Learn)",
                       "url": "https://learn.microsoft.com/windows/win32/adschema/a-dsheuristics"},
}


def uac_step(check_id: str, obj: ObjectFinding, *, param: str, value: bool, flag: UAC,
             title: str, risk: Severity, prerequisites: list[str], why: str) -> RemediationStep:
    """Flip one userAccountControl flag with Set-ADAccountControl (users and computers)."""
    dn = q(obj.distinguished_name or "", "dn")
    ps_val = "$true" if value else "$false"
    ps_rollback = "$false" if value else "$true"
    hexflag = f"0x{int(flag):X}"
    expect_set = "-ne 0" if value else "-eq 0"
    capture = f"(Get-ADObject -Server $Server -Identity $Identity -Properties userAccountControl).userAccountControl"
    body = f"""
$Identity = {dn}
$ADS.before = {capture}
Set-ADAccountControl -Server $Server -Identity $Identity -{param} {ps_val}
$ADS.after = {capture}
$ADS.compliant = (($ADS.after -band {hexflag}) {expect_set})
"""
    rollback = f"""
$Identity = {dn}
$ADS.before = {capture}
Set-ADAccountControl -Server $Server -Identity $Identity -{param} {ps_rollback}
$ADS.after = {capture}
$ADS.compliant = $true
"""
    verify = f"""
$Identity = {dn}
$ADS.after = {capture}
$ADS.compliant = (($ADS.after -band {hexflag}) {expect_set})
"""
    target = obj.distinguished_name or obj.name
    return RemediationStep(
        title=title,
        script=wrap("remediation", check_id, title, target, body),
        rollback_script=wrap("rollback", check_id, "Rollback: " + title, target, rollback),
        verification_script=wrap("verification", check_id, "Verify: " + title, target, verify),
        risk=risk,
        explanation=[
            {"command": "$Server = (Get-ADDomain).PDCEmulator",
             "explanation": "Toutes les lectures/écritures ciblent l'émulateur PDC pour une vérification cohérente."},
            {"command": "Get-ADObject ... -Properties userAccountControl",
             "explanation": "Capture de la valeur userAccountControl avant modification (journalisée, sert au retour arrière)."},
            {"command": f"Set-ADAccountControl -Identity <DN> -{param} {ps_val}",
             "explanation": why},
            {"command": f"$ADS.after -band {hexflag}",
             "explanation": "Relecture de l'attribut et contrôle du bit pour confirmer la correction."},
        ],
        prerequisites=prerequisites,
        changes=[{"object": target, "attribute": "userAccountControl",
                  "before": f"{flag.name}={'0' if value else '1'}", "after": f"{flag.name}={'1' if value else '0'}"}],
    )


def disable_account_step(check_id: str, obj: ObjectFinding, *, risk: Severity,
                         prerequisites: list[str], why: str) -> RemediationStep:
    dn = q(obj.distinguished_name or "", "dn")
    capture = "(Get-ADObject -Server $Server -Identity $Identity -Properties userAccountControl).userAccountControl"
    body = f"""
$Identity = {dn}
$ADS.before = {capture}
Disable-ADAccount -Server $Server -Identity $Identity
$ADS.after = {capture}
$ADS.compliant = (($ADS.after -band 0x2) -ne 0)
"""
    rollback = f"""
$Identity = {dn}
$ADS.before = {capture}
Enable-ADAccount -Server $Server -Identity $Identity
$ADS.after = {capture}
$ADS.compliant = $true
"""
    verify = f"""
$Identity = {dn}
$ADS.after = {capture}
$ADS.compliant = (($ADS.after -band 0x2) -ne 0)
"""
    target = obj.distinguished_name or obj.name
    title = f"Désactiver le compte {obj.name}"
    return RemediationStep(
        title=title, risk=risk, prerequisites=prerequisites,
        script=wrap("remediation", check_id, title, target, body),
        rollback_script=wrap("rollback", check_id, "Rollback: " + title, target, rollback),
        verification_script=wrap("verification", check_id, "Verify: " + title, target, verify),
        explanation=[
            {"command": "Disable-ADAccount -Identity <DN>", "explanation": why},
            {"command": "Enable-ADAccount (rollback)", "explanation": "Le retour arrière réactive le compte ; le mot de passe n'est pas modifié."},
        ],
        changes=[{"object": target, "attribute": "userAccountControl", "before": "ACCOUNTDISABLE=0", "after": "ACCOUNTDISABLE=1"}],
    )


def remove_group_member_step(check_id: str, *, group_dn: str, group_name: str, member_dn: str,
                             member_name: str, risk: Severity, prerequisites: list[str], why: str) -> RemediationStep:
    g = q(group_dn, "dn")
    m = q(member_dn, "dn")
    body = f"""
$Group = {g}
$Member = {m}
$ADS.before = @((Get-ADGroup -Server $Server -Identity $Group -Properties member).member)
Remove-ADGroupMember -Server $Server -Identity $Group -Members $Member -Confirm:$false
$ADS.after = @((Get-ADGroup -Server $Server -Identity $Group -Properties member).member)
$ADS.compliant = -not ($ADS.after -contains $Member)
"""
    rollback = f"""
$Group = {g}
$Member = {m}
Add-ADGroupMember -Server $Server -Identity $Group -Members $Member
$ADS.after = @((Get-ADGroup -Server $Server -Identity $Group -Properties member).member)
$ADS.compliant = ($ADS.after -contains $Member)
"""
    verify = f"""
$Group = {g}
$Member = {m}
$ADS.after = @((Get-ADGroup -Server $Server -Identity $Group -Properties member).member)
$ADS.compliant = -not ($ADS.after -contains $Member)
"""
    title = f"Retirer {member_name} du groupe {group_name}"
    return RemediationStep(
        title=title, risk=risk, prerequisites=prerequisites,
        script=wrap("remediation", check_id, title, group_dn, body),
        rollback_script=wrap("rollback", check_id, "Rollback: " + title, group_dn, rollback),
        verification_script=wrap("verification", check_id, "Verify: " + title, group_dn, verify),
        explanation=[
            {"command": "Get-ADGroup -Properties member", "explanation": "Sauvegarde de la liste des membres directs avant modification."},
            {"command": "Remove-ADGroupMember -Identity <groupe> -Members <membre> -Confirm:$false", "explanation": why},
            {"command": "Add-ADGroupMember (rollback)", "explanation": "Le retour arrière réintègre le membre dans le groupe."},
        ],
        changes=[{"object": group_dn, "attribute": "member", "before": member_dn, "after": "(retiré)"}],
    )


def dc_registry_step(check_id: str, *, dc_host: str, key: str, value_name: str, value: int,
                     title: str, risk: Severity, prerequisites: list[str], why: str,
                     current: int | None, gpo_setting: str) -> RemediationStep:
    """Set a DWORD on a DC through WinRM. GPO remains the preferred, durable method."""
    host = q(dc_host, "hostname")
    k = "'" + key.replace("'", "''") + "'"  # key and value names are application constants
    n = "'" + value_name.replace("'", "''") + "'"
    read = (f"Invoke-Command -ComputerName $Target -ScriptBlock {{ param($k, $n) "
            f"(Get-ItemProperty -Path $k -Name $n -ErrorAction SilentlyContinue).$n }} -ArgumentList $Key, $Name")
    body = f"""
$Target = {host}
$Key = {k}
$Name = {n}
$ADS.before = {read}
Invoke-Command -ComputerName $Target -ScriptBlock {{ param($k, $n, $v) Set-ItemProperty -Path $k -Name $n -Value $v -Type DWord }} -ArgumentList $Key, $Name, {int(value)}
$ADS.after = {read}
$ADS.compliant = ($ADS.after -eq {int(value)})
"""
    if current is None:
        rb_cmd = (f"Invoke-Command -ComputerName $Target -ScriptBlock {{ param($k, $n) "
                  f"Remove-ItemProperty -Path $k -Name $n -ErrorAction SilentlyContinue }} -ArgumentList $Key, $Name")
    else:
        rb_cmd = (f"Invoke-Command -ComputerName $Target -ScriptBlock {{ param($k, $n, $v) "
                  f"Set-ItemProperty -Path $k -Name $n -Value $v -Type DWord }} -ArgumentList $Key, $Name, {int(current)}")
    rollback = f"""
$Target = {host}
$Key = {k}
$Name = {n}
{rb_cmd}
$ADS.after = {read}
$ADS.compliant = $true
"""
    verify = f"""
$Target = {host}
$Key = {k}
$Name = {n}
$ADS.after = {read}
$ADS.compliant = ($ADS.after -eq {int(value)})
"""
    return RemediationStep(
        title=title, risk=risk,
        prerequisites=prerequisites + [
            "WinRM accessible sur le contrôleur de domaine depuis le serveur AD Sentinel.",
            f"Méthode durable recommandée : paramètre GPO « {gpo_setting} » dans la stratégie des contrôleurs de domaine "
            "(sinon une GPO contradictoire peut écraser la valeur).",
        ],
        script=wrap("remediation", check_id, title, dc_host, body, pin_server=False),
        rollback_script=wrap("rollback", check_id, "Rollback: " + title, dc_host, rollback, pin_server=False),
        verification_script=wrap("verification", check_id, "Verify: " + title, dc_host, verify, pin_server=False),
        explanation=[
            {"command": f"Get-ItemProperty {key} -Name {value_name}", "explanation": "Lecture de la valeur actuelle (sauvegardée pour le retour arrière)."},
            {"command": f"Set-ItemProperty ... -Name {value_name} -Value {value} -Type DWord", "explanation": why},
            {"command": "Relecture", "explanation": "Confirme que la valeur effective correspond à la valeur cible."},
        ],
        changes=[{"object": dc_host, "attribute": f"{key}\\{value_name}",
                  "before": "(absent)" if current is None else current, "after": value}],
    )


def manual_step(check_id: str, title: str, target: str, body: str, *, risk: Severity,
                prerequisites: list[str], explanation: list[dict[str, str]],
                modules: tuple[str, ...] = ("ActiveDirectory",)) -> RemediationStep:
    """A documented procedure that AD Sentinel will not execute itself."""
    return RemediationStep(
        title=title, risk=risk, executable=False, prerequisites=prerequisites, explanation=explanation,
        script=wrap("procédure manuelle", check_id, title, target, body, modules=modules),
    )


def dsheuristics_fixed(value: str, position: int, char: str = "0") -> str:
    """Return dSHeuristics with the 1-based ``position`` set to ``char``.

    MS-ADTS 6.1.1.2.4.1.2: positions 10, 20 and 30 must hold '1', '2', '3' when the string reaches
    that length; the string is only shortened by truncation. Setting a character to '0' inside the
    existing string never changes its length, so those markers stay as they were.
    """
    if position > len(value):
        return value
    return value[:position - 1] + char + value[position:]


def dsheuristics_step(check_id: str, obj: ObjectFinding, *, position: int, title: str, why: str,
                      risk: Severity, prerequisites: list[str]) -> RemediationStep | None:
    """Reset one dSHeuristics character to '0' on CN=Directory Service (forest-wide)."""
    if not obj.distinguished_name:
        return None
    dn = q(obj.distinguished_name, "dn")
    old = str(obj.current_value)
    new = dsheuristics_fixed(old, position)
    old_q, new_q = q(old, "dsheuristics"), q(new, "dsheuristics")
    cap = "(Get-ADObject -Server $Server -Identity $Identity -Properties dSHeuristics).dSHeuristics"
    change = ("Set-ADObject -Server $Server -Identity $Identity -Clear dSHeuristics" if set(new) <= {"0"}
              else f"Set-ADObject -Server $Server -Identity $Identity -Replace @{{ dSHeuristics = {new_q} }}")
    ok = f"(-not $ADS.after) -or ($ADS.after.Length -lt {position}) -or ($ADS.after[{position - 1}] -eq '0')"
    body = f"""
$Identity = {dn}
$ADS.before = {cap}
if ($ADS.before -ne {old_q}) {{ throw 'dSHeuristics a changé depuis la collecte : relancer un audit avant correction.' }}
{change}
$ADS.after = {cap}
$ADS.compliant = {ok}
"""
    rollback = f"""
$Identity = {dn}
Set-ADObject -Server $Server -Identity $Identity -Replace @{{ dSHeuristics = {old_q} }}
$ADS.after = {cap}
$ADS.compliant = $true
"""
    verify = f"""
$Identity = {dn}
$ADS.after = {cap}
$ADS.compliant = {ok}
"""
    return RemediationStep(
        title=title, risk=risk, prerequisites=prerequisites + [
            "dSHeuristics s'applique à toute la forêt : modification à réaliser par un administrateur de l'entreprise (Enterprise Admins)."],
        script=wrap("remediation", check_id, title, obj.distinguished_name, body),
        rollback_script=wrap("rollback", check_id, "Rollback: " + title, obj.distinguished_name, rollback),
        verification_script=wrap("verification", check_id, "Verify: " + title, obj.distinguished_name, verify),
        explanation=[
            {"command": "Get-ADObject 'CN=Directory Service,...' -Properties dSHeuristics",
             "explanation": "Relit la valeur et refuse de continuer si elle a changé depuis l'audit (aucune écriture à l'aveugle)."},
            {"command": f"Set-ADObject -Replace @{{ dSHeuristics = '{new}' }}" if not set(new) <= {"0"} else "Set-ADObject -Clear dSHeuristics",
             "explanation": why + f" Seul le caractère n°{position} change ; les autres réglages de la chaîne sont conservés."},
        ],
        changes=[{"object": obj.distinguished_name, "attribute": "dSHeuristics", "before": old, "after": new or "(vide)"}],
    )
