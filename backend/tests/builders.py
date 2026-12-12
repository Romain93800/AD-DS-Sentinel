"""Synthetic snapshots FOR TESTS ONLY.

``vulnerable_lab()`` reproduces a deliberately misconfigured lab domain (one instance of each
weakness); ``hardened_lab()`` is the same domain correctly configured and must not raise any
finding (false-positive guard). These data never reach the application database outside tests.
"""
from __future__ import annotations

import base64
import copy
import struct
from typing import Any

from app.engine.gpo_parse import REG_DWORD, REG_SZ, build_pol

DOM = "DC=lab,DC=local"
SID = "S-1-5-21-1111111111-2222222222-3333333333"
NOW = "2026-12-01T10:00:00+00:00"
RECENT = "2026-11-25T08:00:00+00:00"
OLD = "2024-01-01T08:00:00+00:00"
VERY_OLD = "2019-01-01T08:00:00+00:00"
TWO_MONTHS = "2026-10-01T08:00:00+00:00"   # between builtin_admin_recent_days (35) and inactive_days (90)


def user(sam, rid, uac=0x200, last=RECENT, pwd=RECENT, ou="CN=Users", **kw) -> dict[str, Any]:
    d = {"sam": sam, "dn": f"CN={sam},{ou},{DOM}", "sid": f"{SID}-{rid}", "enabled": not (uac & 2), "uac": uac,
         "last_logon": last, "pwd_last_set": pwd, "when_created": OLD, "spns": [], "admin_count": None,
         "supported_enc_types": None, "allowed_to_delegate_to": [], "rbcd_principals": [], "member_of": [],
         "primary_group_id": 513, "sid_history": [], "sensitive_attributes": [], "upn": f"{sam}@lab.local", "mail": None,
         "script_path": None}
    d.update(kw)
    return d


def computer(name, rid, uac=0x1000, os="Windows 11 Enterprise", ver="10.0 (26100)", last=RECENT, ou="OU=Workstations", **kw):
    d = {"name": name, "sam": name + "$", "dn": f"CN={name},{ou},{DOM}", "sid": f"{SID}-{rid}", "enabled": not (uac & 2),
         "uac": uac, "dns_hostname": f"{name.lower()}.lab.local", "os": os, "os_version": ver, "last_logon": last,
         "pwd_last_set": RECENT, "spns": [], "allowed_to_delegate_to": [], "rbcd_principals": [], "primary_group_id": 515,
         "laps_legacy": False, "laps_windows": True}
    d.update(kw)
    return d


def member(u: dict, path=None, cls="user") -> dict:
    return {"dn": u["dn"], "sid": u["sid"], "name": u.get("sam") or u.get("name"), "object_class": cls,
            "enabled": u.get("enabled", True), "path": path or []}


def group(key, name, sid, direct, effective=None) -> dict:
    return {"key": key, "name": name, "dn": f"CN={name},CN=Users,{DOM}", "sid": sid,
            "direct_members": direct, "effective_members": effective if effective is not None else direct}


def ace(sid, rights, name=None, object_type="00000000-0000-0000-0000-000000000000", inherited=False, inheritance="None", typ="Allow"):
    return {"trustee_sid": sid, "trustee": name, "rights": rights, "type": typ, "object_type": object_type,
            "inherited_object_type": "00000000-0000-0000-0000-000000000000", "is_inherited": inherited,
            "inheritance_type": inheritance}


def dc_host(**reg):
    registry = {"LDAPServerIntegrity": 2, "LdapEnforceChannelBinding": 2, "LmCompatibilityLevel": 5, "NoLMHash": 1}
    registry.update(reg)
    return {"reachable": True, "error": "", "registry_ok": True, "registry": registry,
            "smb": {"enable_smb1": False, "require_signing": True},
            "spooler": {"status": "Stopped", "start_type": "Disabled"},
            "webclient": {"status": "Absent", "start_type": "Disabled"},
            "last_hotfix": {"id": "KB5070000", "installed_on": RECENT},
            "ldap_unsigned_binds_24h": 0, "ldap_simple_binds_no_ssl_24h": 0}


def inf_b64(text: str) -> str:
    """GptTmpl.inf as written by Windows: UTF-16LE with BOM."""
    return base64.b64encode(b"\xff\xfe" + text.replace("\n", "\r\n").encode("utf-16-le")).decode()


def pol_b64(*entries) -> str:
    """entries: (key, value, int | str)."""
    raw = [(k, v, REG_DWORD, struct.pack("<I", d)) if isinstance(d, int) else (k, v, REG_SZ, (d + "\x00").encode("utf-16-le"))
           for k, v, d in entries]
    return base64.b64encode(build_pol(raw)).decode()


DNSCLIENT = r"Software\Policies\Microsoft\Windows NT\DNSClient"
PSLOG = r"Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
WSUS = r"Software\Policies\Microsoft\Windows\WindowsUpdate"
HARDENED = r"Software\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths"
DDP_ID = "31b2f340-016d-11d2-945f-00c04fb984f9"


TIER_ID = "dddddddd-0000-0000-0000-000000000004"


def tier_settings() -> dict:
    inf = rf"""[Privilege Rights]
SeDenyInteractiveLogonRight = *{SID}-512,*{SID}-519
SeDenyRemoteInteractiveLogonRight = *{SID}-512,*{SID}-519
SeDenyNetworkLogonRight = *{SID}-512
"""
    return {"gpo_id": TIER_ID, "gpttmpl": inf_b64(inf)}


DDCP_ID = "6ac1786c-016f-11d2-945f-00c04fb984f9"
AUDIT_ROWS = {"0cce923f": "Credential Validation", "0cce9242": "Kerberos Authentication Service",
              "0cce9240": "Kerberos Service Ticket Operations", "0cce9236": "Computer Account Management",
              "0cce9237": "Security Group Management", "0cce9235": "User Account Management", "0cce923b": "Directory Service Access",
              "0cce923c": "Directory Service Changes", "0cce9215": "Logon", "0cce921b": "Special Logon", "0cce922f": "Audit Policy Change",
              "0cce9228": "Sensitive Privilege Use"}


def audit_csv(skip=()) -> str:
    lines = ["Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value"]
    for g, name in AUDIT_ROWS.items():
        if g not in skip:
            lines.append(f",System,Audit {name},{{{g}-69ae-11d9-bed3-505054503030}},Success and Failure,,3")
    return base64.b64encode(("\n".join(lines) + "\n").encode("utf-8")).decode()


def ddp_settings(ps_logging: bool = True) -> dict:
    inf = rf"""[Unicode]
Unicode=yes
[System Access]
MinimumPasswordLength = 14
ClearTextPassword = 0
LSAAnonymousNameLookup = 0
[Privilege Rights]
SeDebugPrivilege = *S-1-5-32-544
SeBackupPrivilege = *S-1-5-32-544,*S-1-5-32-551
SeInteractiveLogonRight = *S-1-5-32-544,*S-1-5-32-551
[Group Membership]
*S-1-5-32-544__Memberof =
*S-1-5-32-544__Members = *{SID}-512
[Registry Values]
MACHINE\System\CurrentControlSet\Control\Lsa\NoLMHash=4,1
MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel=4,5
MACHINE\System\CurrentControlSet\Control\Lsa\LimitBlankPasswordUse=4,1
MACHINE\System\CurrentControlSet\Control\Lsa\RestrictAnonymousSAM=4,1
MACHINE\System\CurrentControlSet\Services\LDAP\LDAPClientIntegrity=4,1
[Version]
signature="$CHICAGO$"
Revision=1
"""
    pol = [(DNSCLIENT, "EnableMulticast", 0), (WSUS, "WUServer", "https://wsus.lab.local:8531"),
           (HARDENED, r"\\*\SYSVOL", "RequireMutualAuthentication=1, RequireIntegrity=1")]
    if ps_logging:
        pol.append((PSLOG, "EnableScriptBlockLogging", 1))
    return {"gpo_id": DDP_ID, "gpttmpl": inf_b64(inf), "machine_registry_pol": pol_b64(*pol),
            "user_scripts": inf_b64("[Logon]\n0CmdLine=\\\\lab.local\\NETLOGON\\logon.bat\n0Parameters=\n")}


PKS = f"CN=Public Key Services,CN=Services,CN=Configuration,{DOM}"
ENROLL_GUID = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
EKU_CLIENT = "1.3.6.1.5.5.7.3.2"


def template(name, ekus, enrollers, name_flag=0, enrollment_flag=0x29, published=True, extra_aces=(), schema=2):
    dn = f"CN={name},CN=Certificate Templates,{PKS}"
    aces = [ace(f"{SID}-512", "GenericAll", "LAB\\Domain Admins"), ace(f"{SID}-519", "GenericAll", "LAB\\Enterprise Admins")]
    aces += [ace(sid, "ExtendedRight", label, object_type=ENROLL_GUID) for sid, label in enrollers] + list(extra_aces)
    return {"name": name, "display_name": name, "dn": dn, "schema_version": schema, "name_flag": name_flag,
            "enrollment_flag": enrollment_flag, "ra_signature": 0, "ekus": ekus, "application_policies": ekus,
            "published_by": ["LAB-CA"] if published else [],
            "acl": {"object_dn": dn, "object_name": name, "object_type": "certtemplate", "owner_sid": f"{SID}-519", "aces": aces}}


def modules_ok(*names):
    return {n: {"status": "ok", "duration_ms": 10, "error": None, "warnings": [], "commands": []} for n in names}


ALL_MODULES = ("domain", "password_policy", "domain_controllers", "users", "computers", "service_accounts", "privileged_groups",
               "trusts", "ous", "gpos", "gpo_settings", "gpp", "acls", "adcs", "sites", "replication", "dns", "dns_acls", "file_acls")


def hardened_lab() -> dict[str, Any]:
    admin = user("Administrator", 500, uac=0x200 | 0x100000, last=TWO_MONTHS, pwd=RECENT, admin_count=1)  # break-glass, unused
    alice_adm = user("adm-alice", 1101, uac=0x200 | 0x100000, admin_count=1)
    krbtgt = user("krbtgt", 502, uac=0x202, last=None, pwd=RECENT)
    guest = user("Guest", 501, uac=0x222, last=None, pwd=None)
    bob = user("bob", 1201)
    rodc_krbtgt = user("krbtgt_12345", 1450, uac=0x202, last=None)
    dc1 = computer("DC01", 1000, uac=0x82000, os="Windows Server 2025 Datacenter", ver="10.0 (26100)",
                   ou="OU=Domain Controllers", primary_group_id=516, laps_windows=False)
    rodc1 = computer("RODC01", 1002, uac=0x5001000, os="Windows Server 2025 Standard", ver="10.0 (26100)",
                     ou="OU=Domain Controllers", primary_group_id=521, laps_windows=False)
    dc2 = computer("DC02", 1001, uac=0x82000, os="Windows Server 2025 Datacenter", ver="10.0 (26100)",
                   ou="OU=Domain Controllers", primary_group_id=516, laps_windows=False)
    ws1 = computer("WS001", 1301)
    da = group("domain_admins", "Domain Admins", f"{SID}-512", [member(admin), member(alice_adm)])
    admins = group("administrators", "Administrators", "S-1-5-32-544",
                   [{"dn": da["dn"], "sid": da["sid"], "name": "Domain Admins", "object_class": "group", "enabled": None, "path": []}],
                   [member(admin, [da["dn"]]), member(alice_adm, [da["dn"]])])
    groups = [da, admins,
              group("enterprise_admins", "Enterprise Admins", f"{SID}-519", [member(admin)]),
              group("schema_admins", "Schema Admins", f"{SID}-518", []),
              group("account_operators", "Account Operators", "S-1-5-32-548", []),
              group("server_operators", "Server Operators", "S-1-5-32-549", []),
              group("backup_operators", "Backup Operators", "S-1-5-32-551", []),
              group("print_operators", "Print Operators", "S-1-5-32-550", []),
              group("domain_controllers", "Domain Controllers", f"{SID}-516", [member(dc1, cls="computer"), member(dc2, cls="computer")]),
              group("protected_users", "Protected Users", f"{SID}-525", [member(alice_adm)]),
              group("pre_windows_2000", "Pre-Windows 2000 Compatible Access", "S-1-5-32-554", []),
              group("replicator", "Replicator", "S-1-5-32-552", []),
              group("allowed_rodc_prg", "Allowed RODC Password Replication Group", f"{SID}-571", []),
              group("denied_rodc_prg", "Denied RODC Password Replication Group", f"{SID}-572",
                    [{"dn": f"CN=G{rid},CN=Users,{DOM}", "sid": f"{SID}-{rid}", "name": f"G{rid}", "object_class": "group",
                      "enabled": None, "path": []} for rid in (517, 512, 516, 519, 520, 521, 518)]),
              group("dns_admins", "DnsAdmins", f"{SID}-1102", [])]
    return {
        "schema_version": "1.0",
        "collector": {"name": "AD Sentinel Collector", "version": "0.1.0", "host": "ADMIN01", "run_as": "LAB\\audit",
                      "ps_version": "5.1.20348", "server": None, "started_at": NOW, "finished_at": NOW},
        "collection": modules_ok(*ALL_MODULES),
        "domain": {"dns_root": "lab.local", "netbios_name": "LAB", "distinguished_name": DOM, "sid": SID, "forest": "lab.local",
                   "domain_mode": "Windows2025Domain", "forest_mode": "Windows2025Forest", "pdc_emulator": "dc01.lab.local",
                   "configuration_dn": f"CN=Configuration,{DOM}", "machine_account_quota": 0, "ds_heuristics": None,
                   "recycle_bin_enabled": True, "tombstone_lifetime": 180, "laps_legacy_schema": False,
                   "laps_windows_schema": True, "java_schema": False, "sysvol_replication": "DFSR", "dfsr_migration_state": None,
                   "smartcard_pwd_rotation": True, "migration_groups": [],
                   "backups": [{"partition": nc, "last_backup": RECENT, "read": True}
                               for nc in (DOM, f"CN=Configuration,{DOM}", f"CN=Schema,CN=Configuration,{DOM}")],
                   "display_specifier_commands": [{"dn": f"CN=user-Display,CN=409,CN=DisplaySpecifiers,CN=Configuration,{DOM}",
                                                   "attribute": "adminContextMenu",
                                                   "value": "3,&Fiche RH,\\\\lab.local\\NETLOGON\\tools\\fiche.exe"}]},
        "password_policy": {"min_length": 14, "complexity_enabled": True, "reversible_encryption": False, "lockout_threshold": 10,
                            "lockout_duration_minutes": 15, "lockout_observation_minutes": 15, "max_age_days": 365,
                            "min_age_days": 1, "history_count": 24},
        "fine_grained_policies": [],
        "domain_controllers": [{"name": "DC01", "hostname": "dc01.lab.local", "computer_dn": dc1["dn"], "site": "Paris",
                                "os": "Windows Server 2025 Datacenter", "os_version": "10.0 (26100)", "ipv4": "10.0.0.10",
                                "is_global_catalog": True, "is_read_only": False, "fsmo_roles": ["PDCEmulator"], "host": dc_host()},
                               {"name": "DC02", "hostname": "dc02.lab.local", "computer_dn": dc2["dn"], "site": "Paris",
                                "os": "Windows Server 2025 Datacenter", "os_version": "10.0 (26100)", "ipv4": "10.0.0.11",
                                "is_global_catalog": True, "is_read_only": False, "fsmo_roles": [], "host": dc_host()},
                               {"name": "RODC01", "hostname": "rodc01.lab.local", "computer_dn": rodc1["dn"], "site": "Lyon",
                                "os": "Windows Server 2025 Standard", "os_version": "10.0 (26100)", "ipv4": "10.0.1.10",
                                "is_global_catalog": True, "is_read_only": True, "fsmo_roles": [], "host": dc_host(),
                                "rodc": {"reveal_on_demand": [f"CN=Lyon Users,OU=Groups,{DOM}"],
                                         "never_reveal": ["CN=Administrators,CN=Users," + DOM, "CN=Server Operators,CN=Users," + DOM,
                                                          "CN=Backup Operators,CN=Users," + DOM, "CN=Account Operators,CN=Users," + DOM,
                                                          "CN=Denied RODC Password Replication Group,CN=Users," + DOM],
                                         "revealed_users": [bob["dn"]], "krbtgt_link": rodc_krbtgt["dn"]}}],
        "users": [admin, alice_adm, krbtgt, guest, bob, rodc_krbtgt, user("sc-user", 1451 + 50, uac=0x200 | 0x40000)],
        "computers": [dc1, dc2, rodc1, ws1,
                      computer("SQLCLU", 1350, os="Windows Server 2022 Standard", ver="10.0 (20348)", ou="OU=Servers", last=OLD,
                               spns=["MSClusterVirtualServer/SQLCLU", "MSClusterVirtualServer/sqlclu.lab.local"]),
                      computer("AZUREADSSOACC", 1351, os=None, ver=None, ou="CN=Computers", last=None, laps_windows=False)],
        "service_accounts": [{"name": "gmsa-sql", "dn": f"CN=gmsa-sql,CN=Managed Service Accounts,{DOM}", "sid": f"{SID}-1401",
                              "kind": "gmsa", "enabled": True}],
        "privileged_groups": groups,
        "trusts": [{"name": "partner.local", "target": "partner.local", "direction": "Outbound", "trust_type": "Uplevel",
                    "forest_transitive": False, "intra_forest": False, "sid_filtering_quarantined": True,
                    "sid_filtering_forest_aware": False, "trust_attributes": 0x4, "supported_enc_types": 0x18,
                    "when_changed": RECENT}],
        "ous": [{"name": "Domain Controllers", "dn": f"OU=Domain Controllers,{DOM}", "links": []}],
        "gpos": [{"id": "31b2f340-016d-11d2-945f-00c04fb984f9", "name": "Default Domain Policy",
                  "dn": f"CN={{31B2F340-016D-11D2-945F-00C04FB984F9}},CN=Policies,CN=System,{DOM}", "status": "AllSettingsEnabled",
                  "links": [{"target_dn": DOM, "enabled": True, "enforced": False}],
                  "permissions": [{"trustee": "LAB\\Domain Admins", "trustee_sid": f"{SID}-512", "trustee_type": "Group",
                                   "permission": "GpoEditDeleteModifySecurity"},
                                  {"trustee": "NT AUTHORITY\\Authenticated Users", "trustee_sid": "S-1-5-11",
                                   "trustee_type": "WellKnownGroup", "permission": "GpoApply"}]},
                 {"id": DDCP_ID, "name": "Default Domain Controllers Policy", "status": "AllSettingsEnabled",
                  "dn": f"CN={{{DDCP_ID.upper()}}},CN=Policies,CN=System,{DOM}",
                  "links": [{"target_dn": f"OU=Domain Controllers,{DOM}", "enabled": True, "enforced": False}],
                  "permissions": [{"trustee": "LAB\\Domain Admins", "trustee_sid": f"{SID}-512", "trustee_type": "Group",
                                   "permission": "GpoEditDeleteModifySecurity"}]},
                 {"id": TIER_ID, "name": "Tier Restrictions", "status": "AllSettingsEnabled",
                  "dn": f"CN={{{TIER_ID.upper()}}},CN=Policies,CN=System,{DOM}",
                  "links": [{"target_dn": f"OU=Workstations,{DOM}", "enabled": True, "enforced": False}],
                  "permissions": [{"trustee": "LAB\\Domain Admins", "trustee_sid": f"{SID}-512", "trustee_type": "Group",
                                   "permission": "GpoEditDeleteModifySecurity"}]}],
        "gpo_settings": [ddp_settings(), tier_settings(), {"gpo_id": DDCP_ID, "machine_audit_csv": audit_csv()}],
        "deployed_file_acls": [{"path": "\\\\lab.local\\NETLOGON\\logon.bat", "kind": "script", "source": f"gpo:{DDP_ID}", "exists": True,
                                "owner_sid": "S-1-5-32-544",
                                "aces": [{"trustee_sid": "S-1-5-32-544", "trustee": "BUILTIN\\Administrators", "rights": "FullControl",
                                          "mask": 2032127, "type": "Allow", "is_inherited": True}]}],
        "gpp_passwords": [],
        "acls": [{"object_dn": DOM, "object_name": "lab.local", "object_type": "domain", "owner_sid": f"{SID}-512",
                  "aces": [ace(f"{SID}-512", "GenericAll"), ace("S-1-5-9", "ExtendedRight", object_type="1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"),
                           ace("S-1-5-11", "ReadProperty, GenericExecute")]},
                 {"object_dn": f"CN=AdminSDHolder,CN=System,{DOM}", "object_type": "adminsdholder", "owner_sid": f"{SID}-512",
                  "aces": [ace("S-1-5-32-544", "GenericAll")]},
                 {"object_dn": da["dn"], "object_name": "Domain Admins", "object_type": "group", "owner_sid": f"{SID}-512",
                  "aces": [ace(f"{SID}-512", "GenericAll")]},
                 {"object_dn": f"OU=Domain Controllers,{DOM}", "object_name": "Domain Controllers", "object_type": "ou",
                  "owner_sid": f"{SID}-512", "aces": [ace(f"{SID}-512", "GenericAll"), ace("S-1-5-11", "ReadProperty"),
                                                       ace("S-1-1-0", "Delete, DeleteTree", "Everyone", typ="Deny")]},
                 {"object_dn": f"CN={{31B2F340-016D-11D2-945F-00C04FB984F9}},CN=Policies,CN=System,{DOM}", "object_name": "Default Domain Policy",
                  "object_type": "gpo", "owner_sid": f"{SID}-512", "aces": [ace(f"{SID}-512", "GenericAll")]},
                 {"object_dn": admin["dn"], "object_name": "Administrator", "object_type": "user", "owner_sid": f"{SID}-512",
                  "aces": [ace("S-1-5-10", "WriteProperty", object_type="5b47d60f-6090-40b2-9f37-2a4de88f3063")]}],
        "cert_authorities": [{"name": "LAB-CA", "dn": f"CN=LAB-CA,CN=Enrollment Services,{PKS}", "dns_hostname": "pki01.lab.local",
                              "templates": ["User"],
                              "certificates": [{"subject": "CN=LAB-CA, DC=lab, DC=local", "thumbprint": "AB" * 20,
                                                "signature_algorithm": "sha256RSA", "signature_oid": "1.2.840.113549.1.1.11",
                                                "key_algorithm": "RSA", "key_size": 4096, "not_after": "2035-01-01T00:00:00+00:00"}]}],
        # User template: real flags (0xA6000000 stored as a signed 32-bit integer), Domain Users may enroll - not vulnerable
        "cert_stores": [{"kind": "root", "name": "LAB-ROOT", "dn": f"CN=LAB-ROOT,CN=Certification Authorities,{PKS}",
                         "certificates": [{"subject": "CN=LAB-ROOT", "thumbprint": "EF" * 20, "signature_algorithm": "sha256RSA",
                                           "signature_oid": "1.2.840.113549.1.1.11", "key_algorithm": "RSA", "key_size": 4096,
                                           "key_exponent": 65537, "not_after": "2040-01-01T00:00:00+00:00"}]}],
        "cert_templates": [template("User", [EKU_CLIENT, "1.3.6.1.4.1.311.10.3.4", "1.3.6.1.5.5.7.3.4"], [(f"{SID}-513", "LAB\\Domain Users")],
                                    name_flag=-1509949440)],
        "sites": [{"name": "Paris", "subnets": ["10.0.0.0/24"]}],
        "subnets": [{"name": "10.0.0.0/24", "site": "Paris"}],
        "replication_failures": [],
        "dns_zones": [{"server": "dc01.lab.local", "name": "lab.local", "dynamic_update": "Secure", "is_ds_integrated": True,
                       "secure_secondaries": "NoTransfer"}],
        "dns_zone_acls": [{"object_dn": f"DC=lab.local,CN=MicrosoftDNS,DC=DomainDnsZones,{DOM}", "object_name": "lab.local",
                           "object_type": "dnszone", "owner_sid": f"{SID}-512",
                           "aces": [ace(f"{SID}-1102", "GenericAll", "LAB\\DnsAdmins"), ace(f"{SID}-515", "CreateChild", "LAB\\Domain Computers")]}],
    }


def vulnerable_lab() -> dict[str, Any]:
    s = hardened_lab()
    users = {u["sam"]: u for u in s["users"]}
    # Accounts
    s["users"].append(user("old.user", 1202, last=OLD))                                          # ACC-001
    users["adm-alice"]["uac"] |= 0x10000                                                         # ACC-002
    users["adm-alice"]["uac"] &= ~0x100000                                                       # ACC-007 (+ remove from PU below)
    s["users"].append(user("nopwd", 1203, uac=0x200 | 0x20))                                     # ACC-003
    s["users"].append(user("reversible", 1204, uac=0x200 | 0x80))                                # ACC-004
    s["users"].append(user("unix", 1205, sensitive_attributes=["unixUserPassword"]))            # ACC-006
    users["Administrator"]["pwd_last_set"] = VERY_OLD                                           # ACC-008
    s["users"].append(user("migrated", 1206, sid_history=["S-1-5-21-9-9-9-512"]))               # ACC-009 (critical)
    users["Guest"]["uac"] = 0x220                                                                # ACC-010
    users["Guest"]["enabled"] = True
    # Kerberos
    s["users"].append(user("asrep", 1207, uac=0x200 | 0x400000))                                 # KRB-001
    svc = user("svc-sql", 1208, spns=["MSSQLSvc/sql01.lab.local:1433"], pwd=VERY_OLD, supported_enc_types=4)  # KRB-002, KRB-009
    s["users"].append(svc)
    users["krbtgt"]["pwd_last_set"] = VERY_OLD                                                   # KRB-007
    s["users"].append(user("des", 1209, uac=0x200 | 0x200000))                                   # KRB-008
    app = computer("APP01", 1302, uac=0x1000 | 0x80000, os="Windows Server 2019 Standard", ver="10.0 (17763)", ou="OU=Servers")  # KRB-003
    web = computer("WEB01", 1303, uac=0x1000 | 0x1000000, os="Windows Server 2022 Standard", ver="10.0 (20348)", ou="OU=Servers",
                   allowed_to_delegate_to=["ldap/dc01.lab.local", "http/intranet.lab.local"])  # KRB-004, KRB-005
    s["computers"] += [app, web]
    dc1 = s["computers"][0]
    dc1["rbcd_principals"] = [web["sid"]]                                                        # KRB-006
    # LDAP / auth (DC host + domain)
    s["domain_controllers"][0]["host"] = dc_host(LDAPServerIntegrity=1, LdapEnforceChannelBinding=0,
                                                  LmCompatibilityLevel=None, NoLMHash=0)       # LDP-001/002, AUTH-001, AUTH-006
    s["domain_controllers"][0]["host"]["ldap_unsigned_binds_24h"] = 42
    s["domain_controllers"][0]["host"]["smb"] = {"enable_smb1": True, "require_signing": False}  # AUTH-002/003
    s["domain_controllers"][0]["host"]["spooler"] = {"status": "Running", "start_type": "Automatic"}  # AUTH-004
    s["domain_controllers"][0]["host"]["last_hotfix"] = {"id": "KB5030000", "installed_on": OLD}    # INF-008
    s["domain_controllers"][0]["os"] = "Windows Server 2012 R2 Standard"                       # INF-001 (critical)
    s["domain_controllers"][0]["os_version"] = "6.3 (9600)"
    s["domain"]["ds_heuristics"] = "0000002"                                                     # LDP-003
    s["domain"]["machine_account_quota"] = 10                                                    # AUTH-005
    # GPO
    s["gpp_passwords"] = [{"gpo_id": "aaaaaaaa-0000-0000-0000-000000000001",
                           "file": "\\\\lab.local\\SYSVOL\\lab.local\\Policies\\{AAAAAAAA-0000-0000-0000-000000000001}\\Machine\\Preferences\\Groups\\Groups.xml",
                           "element": "User", "account_name": "Administrator"}]                 # GPO-001
    s["gpos"][0]["permissions"].append({"trustee": "LAB\\Domain Users", "trustee_sid": f"{SID}-513", "trustee_type": "Group",
                                        "permission": "GpoEdit"})                               # GPO-002
    s["gpos"][0]["permissions"].append({"trustee": "LAB\\gpo-editors", "trustee_sid": f"{SID}-1502", "trustee_type": "Group",
                                        "permission": "GpoEdit"})                               # GPO-003
    s["gpos"].append({"id": "bbbbbbbb-0000-0000-0000-000000000002", "name": "Old test GPO", "status": "AllSettingsEnabled",
                      "links": [], "permissions": []})                                           # GPO-004
    s["password_policy"].update(min_length=7, lockout_threshold=0)                               # GPO-005 (critical)
    # Permissions
    s["acls"][0]["aces"].append(ace("S-1-5-11", "WriteDacl", "NT AUTHORITY\\Authenticated Users"))            # ACL-001
    s["acls"][0]["aces"].append(ace(f"{SID}-1601", "ExtendedRight", "LAB\\backup-tool",
                                    object_type="1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"))                         # ACL-002
    s["acls"][1]["aces"].append(ace(f"{SID}-1210", "GenericAll", "LAB\\mallory"))                                    # ACL-003
    s["acls"][2]["aces"].append(ace(f"{SID}-1503", "WriteProperty", "LAB\\it-support",
                                    object_type="bf9679c0-0de6-11d0-a285-00aa003049e2"))                         # ACL-004
    s["acls"][4]["aces"].append(ace(f"{SID}-1503", "WriteProperty", "LAB\\it-support",
                                    object_type="f30e3bc1-9ff0-11d1-b603-0000f80367c1"))                         # ACL-006
    s["acls"][5]["aces"].append(ace(f"{SID}-1210", "ExtendedRight", "LAB\\mallory",
                                    object_type="00299570-246d-11d0-a768-00aa006e0529"))                         # ACL-007
    s["acls"].append({"object_dn": f"OU=Workstations,{DOM}", "object_name": "Workstations", "object_type": "ou",
                      "owner_sid": f"{SID}-1210", "aces": [ace(f"{SID}-513", "GenericAll", "LAB\\Domain Users", inheritance="Descendents")]})  # ACL-005, ACL-008
    # Infrastructure
    s["computers"].append(computer("XP01", 1304, os="Windows XP Professional", ver="5.1 (2600)"))  # INF-002
    s["domain"]["domain_mode"] = "Windows2008R2Domain"                                              # INF-003
    s["trusts"][0]["sid_filtering_quarantined"] = False                                              # INF-004
    s["domain"]["recycle_bin_enabled"] = False                                                       # INF-005
    s["domain"]["sysvol_replication"] = "FRS"                                                        # INF-006
    s["domain"]["dfsr_migration_state"] = 0
    s["replication_failures"] = [{"server": "dc02.lab.local", "partner": "dc01", "failure_count": 12, "last_error": 1722}]  # INF-007
    s["computers"].append(computer("WS002", 1305, laps_windows=False))                               # INF-009
    s["dns_zones"][0]["dynamic_update"] = "NonsecureAndSecure"                                       # INF-010
    s["subnets"].append({"name": "10.9.0.0/24", "site": None})                                       # INF-011
    # Privileged
    pg = {g["key"]: g for g in s["privileged_groups"]}
    extra_users = [user(f"adm-{i}", 1700 + i, last=OLD if i == 0 else RECENT) for i in range(5)]   # adm-0: ACC-005
    s["users"] += extra_users
    extra_da = [member(u) for u in extra_users]
    pg["domain_admins"]["direct_members"] += extra_da + [member(svc), member(app, cls="computer")]           # PRV-001/005/006
    pg["domain_admins"]["effective_members"] = pg["domain_admins"]["direct_members"]
    pg["schema_admins"]["direct_members"] = pg["schema_admins"]["effective_members"] = [member(users["adm-alice"])]  # PRV-002
    pg["enterprise_admins"]["direct_members"].append(member(users["adm-alice"]))                                     # PRV-003
    pg["account_operators"]["direct_members"] = pg["account_operators"]["effective_members"] = [member(users["bob"])]  # PRV-004
    dnsop = user("dns-op", 1803)
    s["users"].append(dnsop)
    pg["dns_admins"]["direct_members"] = pg["dns_admins"]["effective_members"] = [member(dnsop)]                     # PRV-007
    disabled = user("ex-admin", 1801, uac=0x202)
    s["users"].append(disabled)
    helpdesk = {"dn": f"CN=helpdesk,OU=Groups,{DOM}", "sid": f"{SID}-1501", "name": "helpdesk", "object_class": "group", "path": []}
    hd_member = user("hd-tech", 1802)
    s["users"].append(hd_member)
    pg["administrators"]["direct_members"] += [member(disabled), helpdesk]                                         # PRV-008, PRV-009
    pg["administrators"]["effective_members"] += [member(disabled), member(hd_member, [helpdesk["dn"]])]
    pg["protected_users"]["direct_members"] = pg["protected_users"]["effective_members"] = []
    users["adm-alice"]["pwd_last_set"] = OLD                                                                       # PRV-010
    users["Administrator"]["last_logon"] = RECENT                                                                 # PRV-011
    # PRV-012: Protected Users emptied above -> adm-alice (and adm-0..4) are Tier 0 accounts outside the group
    # ---- PingCastle gap batch 1
    s["users"].append(user("noexpire", 1211, uac=0x200 | 0x10000))                                               # ACC-011
    s["users"].append(user("hidden", 1212, primary_group_id=512))                                                 # ACC-012 (critical)
    s["computers"].append(computer("LEGACY01", 1306, uac=0x1000 | 0x80))                                          # ACC-013
    s["users"].append(user("former-admin", 1213, admin_count=1))                                                  # ACC-014
    s["users"].append(user("dup", 1214, dn=f"CN=dup\\0ACNF:6f1d2b3c-0000-4000-8000-000000000001,CN=Users,{DOM}"))  # ACC-015
    h = list("0" * 21)
    h[2], h[6], h[7], h[9], h[15], h[19], h[20] = "1", "2", "1", "1", "8", "2", "1"                            # LDP-005/003/004, marker, ACL-010, marker, LDP-006
    s["domain"]["ds_heuristics"] = "".join(h)
    fsp = lambda sid: {"dn": f"CN={sid},CN=ForeignSecurityPrincipals,{DOM}", "sid": sid, "name": None,
                       "object_class": "foreignSecurityPrincipal", "enabled": None, "path": []}
    pg["pre_windows_2000"]["direct_members"] = pg["pre_windows_2000"]["effective_members"] = [fsp("S-1-5-7"), fsp("S-1-5-11")]  # LDP-007/008
    host = s["domain_controllers"][0]["host"]
    host["registry"].update(RestrictAnonymousSAM=0, RefusePasswordChange=1)                                       # AUTH-007, INF-021
    host["webclient"] = {"status": "Running", "start_type": "Manual"}                                            # AUTH-008
    s["computers"].append(computer("OLDPC", 1307, last=OLD))                                                      # INF-012
    s["computers"].append(computer("FROZEN01", 1308, pwd_last_set=OLD))                                           # INF-013
    dc2 = next(c for c in s["computers"] if c["name"] == "DC02")
    dc2["last_logon"], dc2["pwd_last_set"] = OLD, OLD                                                             # INF-014, INF-015 (retired DC)
    s["domain_controllers"] = [d for d in s["domain_controllers"] if d["name"] != "DC02"]                       # INF-016
    s["trusts"].append({"name": "nt4.legacy", "target": "NT4LEGACY", "direction": "Inbound", "trust_type": "Downlevel",
                        "forest_transitive": False, "intra_forest": False, "trust_attributes": 0,
                        "supported_enc_types": None, "when_changed": RECENT})                                      # INF-017
    s["trusts"][0].update(trust_attributes=0x800, supported_enc_types=0x4, when_changed=OLD)                     # INF-018/019/020
    # ---- PingCastle gap batch 2: GPO content
    s["gpo_settings"] = [ddp_settings(ps_logging=False)]                                                          # GPO-007
    base_id = "cccccccc-0000-0000-0000-000000000003"
    s["gpos"].append({"id": base_id, "name": "Workstation Baseline", "status": "AllSettingsEnabled",
                      "dn": f"CN={{{base_id.upper()}}},CN=Policies,CN=System,{DOM}",
                      "links": [{"target_dn": f"OU=Workstations,{DOM}", "enabled": True, "enforced": False},
                                {"target_dn": f"OU=Domain Controllers,{DOM}", "enabled": True, "enforced": False}], "permissions": []})
    bad_inf = rf"""[System Access]
ClearTextPassword = 1
LSAAnonymousNameLookup = 1
[Privilege Rights]
SeDebugPrivilege = *S-1-5-32-544,*S-1-5-11
SeInteractiveLogonRight = *S-1-5-32-544,Everyone
[Group Membership]
*S-1-5-32-544__Members = *{SID}-512,*{SID}-513
[Registry Values]
MACHINE\System\CurrentControlSet\Control\Lsa\NoLMHash=4,0
MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel=4,1
MACHINE\System\CurrentControlSet\Control\Lsa\LimitBlankPasswordUse=4,0
MACHINE\System\CurrentControlSet\Control\Lsa\RestrictAnonymousSAM=4,0
MACHINE\System\CurrentControlSet\Services\LDAP\LDAPClientIntegrity=4,0
"""
    s["gpo_settings"].append({"gpo_id": base_id, "gpttmpl": inf_b64(bad_inf), "machine_registry_pol": pol_b64(
        (DNSCLIENT, "EnableMulticast", 1), (WSUS, "WUServer", "http://wsus.lab.local:8530"),
        (HARDENED, r"\\*\SYSVOL", "RequireMutualAuthentication=0, RequireIntegrity=1"))})
    # ---- PingCastle gap batch 3: ADCS
    du, au = (f"{SID}-513", "LAB\\Domain Users"), ("S-1-5-11", "NT AUTHORITY\\Authenticated Users")
    s["cert_templates"] += [
        template("VulnWeb", [EKU_CLIENT], [du], name_flag=0x1),                                                   # PKI-001 (ESC1)
        template("AnyPurpose", [], [au]),                                                                         # PKI-002 (ESC2)
        template("AgentTpl", ["1.3.6.1.4.1.311.20.2.1"], [du]),                                                   # PKI-003 (ESC3)
        template("NoSecExt", [EKU_CLIENT], [du], enrollment_flag=0x80029),                                        # PKI-005 (ESC9)
        template("Editable", [EKU_CLIENT], [], published=False, extra_aces=[ace("S-1-5-11", "GenericWrite", au[1])]),  # PKI-004 (ESC4)
    ]
    s["cert_authorities"][0]["templates"] += ["VulnWeb", "AnyPurpose", "AgentTpl", "NoSecExt"]
    s["cert_authorities"][0]["certificates"].append({"subject": "CN=LAB-CA-OLD", "thumbprint": "CD" * 20, "signature_algorithm": "sha1RSA",
                                                     "signature_oid": "1.2.840.113549.1.1.5", "key_algorithm": "RSA", "key_size": 1024,
                                                     "not_after": "2030-01-01T00:00:00+00:00"})                          # PKI-006
    # ---- PingCastle gap batch 4
    s["users"].append(user("fake", 1215, upn="adm-alice@lab.local"))                                             # ACC-016 (high)
    s["computers"].append(computer("EVIL01", 1309, dns_hostname="dc01.lab.local", creator_sid=f"{SID}-1210"))  # ACC-017 (critical)
    s["computers"].append(computer("JOINED01", 1310, creator_sid=f"{SID}-1210", owner_sid=f"{SID}-1210"))     # ACC-018
    s["users"].append(user("svc-backdoor", 1216, allowed_to_delegate_to=["krbtgt/LAB"]))                        # KRB-010
    users["adm-alice"]["mail"] = "alice@lab.local"                                                               # PRV-019
    rodc = next(d for d in s["domain_controllers"] if d["name"] == "RODC01")["rodc"]
    rodc["reveal_on_demand"].append(pg["domain_admins"]["dn"])                                                   # PRV-013
    rodc["revealed_users"].append(users["adm-alice"]["dn"])                                                      # PRV-014
    rodc["never_reveal"].remove("CN=Backup Operators,CN=Users," + DOM)                                          # PRV-015
    pg["allowed_rodc_prg"]["direct_members"] = pg["allowed_rodc_prg"]["effective_members"] = [member(user("branch-user", 1217))]  # PRV-016
    pg["denied_rodc_prg"]["direct_members"] = [m for m in pg["denied_rodc_prg"]["direct_members"] if not m["sid"].endswith("-517")]  # PRV-017
    s["users"].append(user("krbtgt_99999", 1451, uac=0x202, last=None))                                          # PRV-018
    pg["pre_windows_2000"]["direct_members"].append({"dn": f"CN=Domain Users,CN=Users,{DOM}", "sid": f"{SID}-513",
                                                     "name": "Domain Users", "object_class": "group", "enabled": None, "path": []})  # LDP-009
    s["domain"]["java_schema"] = True                                                                            # INF-022
    s["dns_zones"][0]["secure_secondaries"] = "TransferAnyServer"                                               # INF-023
    s["dns_zone_acls"][0]["aces"].append(ace("S-1-5-11", "CreateChild", "NT AUTHORITY\\Authenticated Users")) # INF-024
    s["gpo_settings"] = [x for x in s["gpo_settings"] if x["gpo_id"] != TIER_ID]                                 # GPO-019
    s["gpo_settings"][-1]["machine_scripts"] = inf_b64("[Startup]\n0CmdLine=\\\\files.partner.local\\scripts\\start.cmd\n0Parameters=\n")  # GPO-020
    s["users"].append(user("scripted", 1218, script_path="\\\\evil-host\\share\\logon.bat"))             # GPO-020
    s["cert_stores"].append({"kind": "root", "name": "OLD-ROOT", "dn": f"CN=OLD-ROOT,CN=Certification Authorities,{PKS}",
                             "certificates": [{"subject": "CN=OLD-ROOT", "thumbprint": "AA" * 20, "signature_algorithm": "md5RSA",
                                               "signature_oid": "1.2.840.113549.1.1.4", "key_algorithm": "RSA", "key_size": 2048,
                                               "key_exponent": 3, "not_after": "2031-01-01T00:00:00+00:00"}]})             # PKI-006 (high)
    # ACL-011: the Workstations OU (added above) has no deletion protection
    # ---- PingCastle gap batch 5
    s["users"].append(user("sc-old", 1219, uac=0x200 | 0x40000, pwd=VERY_OLD))                                  # ACC-019
    s["domain"]["smartcard_pwd_rotation"] = False                                                                # ACC-020
    s["domain"]["migration_groups"] = [{"name": "LAB$$$", "dn": f"CN=LAB$$$,CN=Users,{DOM}"}]                  # ACC-021
    s["acls"][0]["aces"].append(ace(f"{SID}-527", "GenericAll"))                                                 # ACL-012 (adprep 2016 ACE)
    s["acls"][0]["aces"].append(ace(f"{SID}-1120", "WriteDacl", "LAB\\Exchange Windows Permissions"))         # ACL-001 (Exchange context)
    s["computers"].append(computer("OLDCLU", 1352, ou="OU=Servers", spns=["MSClusterVirtualServer/OLDCLU"], pwd_last_set=OLD))  # INF-025
    sso = next(c for c in s["computers"] if c["name"] == "AZUREADSSOACC")
    sso["pwd_last_set"] = OLD                                                                                    # INF-026
    s["domain"]["backups"][0]["last_backup"] = OLD                                                               # INF-027
    s["domain"]["backups"][2]["last_backup"] = None                                                              # INF-027 (never)
    s["gpo_settings"].append({"gpo_id": DDCP_ID, "machine_audit_csv": audit_csv(skip=("0cce923c", "0cce9240"))})  # GPO-021
    s["domain"]["display_specifier_commands"].append({"dn": f"CN=computer-Display,CN=409,CN=DisplaySpecifiers,CN=Configuration,{DOM}",
                                                      "attribute": "adminContextMenu",
                                                      "value": "4,&Inventaire,\\\\tools.partner.local\\share\\inv.exe"})  # GPO-022
    s["deployed_file_acls"].append({"path": f"\\\\lab.local\\SYSVOL\\lab.local\\Policies\\{{{DDP_ID.upper()}}}\\Machine\\Scripts\\Startup\\deploy.ps1",
                                    "kind": "script", "source": f"gpo:{DDP_ID}", "exists": True, "owner_sid": f"{SID}-1210",
                                    "aces": [{"trustee_sid": "S-1-5-11", "trustee": "NT AUTHORITY\\Authenticated Users", "rights": "Modify, Synchronize",
                                              "mask": 1245631, "type": "Allow", "is_inherited": False}]})              # GPO-023 (critical)
    s["gpo_settings"][1]["machine_files"] = base64.b64encode(
        '<?xml version="1.0" encoding="utf-8"?><Files><File name="agent.msi"><Properties action="U" fromPath="\\\\cdn.partner.local\\pkg\\agent.msi" targetPath="C:\\Temp\\agent.msi"/></File></Files>'.encode("utf-8")).decode()  # GPO-020 (Files.xml)
    # GPO-006 (EnableMulticast=1), 008 (NoLMHash), 009 (ClearTextPassword), 010 (LmCompat 1), 011 (SeDebug Auth Users),
    # 012 (logon on DCs for Everyone), 013 (Domain Users in local Administrators), 014 (anonymous), 015 (LDAP client),
    # 016 (blank passwords), 017 (hardened paths), 018 (WSUS http)
    return s


def without_modules(snap: dict, *names: str) -> dict:
    s = copy.deepcopy(snap)
    for n in names:
        s["collection"][n] = {"status": "failed", "error": "Accès refusé", "warnings": [], "commands": []}
    return s
