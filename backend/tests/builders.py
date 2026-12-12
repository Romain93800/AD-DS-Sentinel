"""Synthetic snapshots FOR TESTS ONLY.

``vulnerable_lab()`` reproduces a deliberately misconfigured lab domain (one instance of each
weakness); ``hardened_lab()`` is the same domain correctly configured and must not raise any
finding (false-positive guard). These data never reach the application database outside tests.
"""
from __future__ import annotations

import copy
from typing import Any

DOM = "DC=lab,DC=local"
SID = "S-1-5-21-1111111111-2222222222-3333333333"
NOW = "2026-12-01T10:00:00+00:00"
RECENT = "2026-11-25T08:00:00+00:00"
OLD = "2024-01-01T08:00:00+00:00"
VERY_OLD = "2019-01-01T08:00:00+00:00"


def user(sam, rid, uac=0x200, last=RECENT, pwd=RECENT, ou="CN=Users", **kw) -> dict[str, Any]:
    d = {"sam": sam, "dn": f"CN={sam},{ou},{DOM}", "sid": f"{SID}-{rid}", "enabled": not (uac & 2), "uac": uac,
         "last_logon": last, "pwd_last_set": pwd, "when_created": OLD, "spns": [], "admin_count": None,
         "supported_enc_types": None, "allowed_to_delegate_to": [], "rbcd_principals": [], "member_of": [],
         "primary_group_id": 513, "sid_history": [], "sensitive_attributes": []}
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


def ace(sid, rights, name=None, object_type="00000000-0000-0000-0000-000000000000", inherited=False, inheritance="None"):
    return {"trustee_sid": sid, "trustee": name, "rights": rights, "type": "Allow", "object_type": object_type,
            "inherited_object_type": "00000000-0000-0000-0000-000000000000", "is_inherited": inherited,
            "inheritance_type": inheritance}


def dc_host(**reg):
    registry = {"LDAPServerIntegrity": 2, "LdapEnforceChannelBinding": 2, "LmCompatibilityLevel": 5, "NoLMHash": 1}
    registry.update(reg)
    return {"reachable": True, "error": "", "registry_ok": True, "registry": registry,
            "smb": {"enable_smb1": False, "require_signing": True},
            "spooler": {"status": "Stopped", "start_type": "Disabled"},
            "last_hotfix": {"id": "KB5070000", "installed_on": RECENT},
            "ldap_unsigned_binds_24h": 0, "ldap_simple_binds_no_ssl_24h": 0}


def modules_ok(*names):
    return {n: {"status": "ok", "duration_ms": 10, "error": None, "warnings": [], "commands": []} for n in names}


ALL_MODULES = ("domain", "password_policy", "domain_controllers", "users", "computers", "service_accounts", "privileged_groups",
               "trusts", "ous", "gpos", "gpp", "acls", "sites", "replication", "dns")


def hardened_lab() -> dict[str, Any]:
    admin = user("Administrator", 500, uac=0x200 | 0x100000, last=RECENT, pwd=RECENT, admin_count=1)
    alice_adm = user("adm-alice", 1101, uac=0x200 | 0x100000, admin_count=1)
    krbtgt = user("krbtgt", 502, uac=0x202, last=None, pwd=RECENT)
    guest = user("Guest", 501, uac=0x222, last=None, pwd=None)
    bob = user("bob", 1201)
    dc1 = computer("DC01", 1000, uac=0x82000, os="Windows Server 2025 Datacenter", ver="10.0 (26100)",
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
              group("domain_controllers", "Domain Controllers", f"{SID}-516", [member(dc1, cls="computer")]),
              group("protected_users", "Protected Users", f"{SID}-525", [member(alice_adm)]),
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
                   "laps_windows_schema": True, "sysvol_replication": "DFSR", "dfsr_migration_state": None},
        "password_policy": {"min_length": 14, "complexity_enabled": True, "reversible_encryption": False, "lockout_threshold": 10,
                            "lockout_duration_minutes": 15, "lockout_observation_minutes": 15, "max_age_days": 365,
                            "min_age_days": 1, "history_count": 24},
        "fine_grained_policies": [],
        "domain_controllers": [{"name": "DC01", "hostname": "dc01.lab.local", "computer_dn": dc1["dn"], "site": "Paris",
                                "os": "Windows Server 2025 Datacenter", "os_version": "10.0 (26100)", "ipv4": "10.0.0.10",
                                "is_global_catalog": True, "is_read_only": False, "fsmo_roles": ["PDCEmulator"], "host": dc_host()}],
        "users": [admin, alice_adm, krbtgt, guest, bob],
        "computers": [dc1, ws1],
        "service_accounts": [{"name": "gmsa-sql", "dn": f"CN=gmsa-sql,CN=Managed Service Accounts,{DOM}", "sid": f"{SID}-1401",
                              "kind": "gmsa", "enabled": True}],
        "privileged_groups": groups,
        "trusts": [{"name": "partner.local", "target": "partner.local", "direction": "Outbound", "trust_type": "Uplevel",
                    "forest_transitive": False, "intra_forest": False, "sid_filtering_quarantined": True,
                    "sid_filtering_forest_aware": False}],
        "ous": [{"name": "Domain Controllers", "dn": f"OU=Domain Controllers,{DOM}", "links": []}],
        "gpos": [{"id": "31b2f340-016d-11d2-945f-00c04fb984f9", "name": "Default Domain Policy",
                  "dn": f"CN={{31B2F340-016D-11D2-945F-00C04FB984F9}},CN=Policies,CN=System,{DOM}", "status": "AllSettingsEnabled",
                  "links": [{"target_dn": DOM, "enabled": True, "enforced": False}],
                  "permissions": [{"trustee": "LAB\\Domain Admins", "trustee_sid": f"{SID}-512", "trustee_type": "Group",
                                   "permission": "GpoEditDeleteModifySecurity"},
                                  {"trustee": "NT AUTHORITY\\Authenticated Users", "trustee_sid": "S-1-5-11",
                                   "trustee_type": "WellKnownGroup", "permission": "GpoApply"}]}],
        "gpp_passwords": [],
        "acls": [{"object_dn": DOM, "object_name": "lab.local", "object_type": "domain", "owner_sid": f"{SID}-512",
                  "aces": [ace(f"{SID}-512", "GenericAll"), ace("S-1-5-9", "ExtendedRight", object_type="1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"),
                           ace("S-1-5-11", "ReadProperty, GenericExecute")]},
                 {"object_dn": f"CN=AdminSDHolder,CN=System,{DOM}", "object_type": "adminsdholder", "owner_sid": f"{SID}-512",
                  "aces": [ace("S-1-5-32-544", "GenericAll")]},
                 {"object_dn": da["dn"], "object_name": "Domain Admins", "object_type": "group", "owner_sid": f"{SID}-512",
                  "aces": [ace(f"{SID}-512", "GenericAll")]},
                 {"object_dn": f"OU=Domain Controllers,{DOM}", "object_name": "Domain Controllers", "object_type": "ou",
                  "owner_sid": f"{SID}-512", "aces": [ace(f"{SID}-512", "GenericAll"), ace("S-1-5-11", "ReadProperty")]},
                 {"object_dn": f"CN={{31B2F340-016D-11D2-945F-00C04FB984F9}},CN=Policies,CN=System,{DOM}", "object_name": "Default Domain Policy",
                  "object_type": "gpo", "owner_sid": f"{SID}-512", "aces": [ace(f"{SID}-512", "GenericAll")]},
                 {"object_dn": admin["dn"], "object_name": "Administrator", "object_type": "user", "owner_sid": f"{SID}-512",
                  "aces": [ace("S-1-5-10", "WriteProperty", object_type="5b47d60f-6090-40b2-9f37-2a4de88f3063")]}],
        "sites": [{"name": "Paris", "subnets": ["10.0.0.0/24"]}],
        "subnets": [{"name": "10.0.0.0/24", "site": "Paris"}],
        "replication_failures": [],
        "dns_zones": [{"server": "dc01.lab.local", "name": "lab.local", "dynamic_update": "Secure", "is_ds_integrated": True}],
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
    return s


def without_modules(snap: dict, *names: str) -> dict:
    s = copy.deepcopy(snap)
    for n in names:
        s["collection"][n] = {"status": "failed", "error": "Accès refusé", "warnings": [], "commands": []}
    return s
