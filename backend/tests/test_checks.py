"""Detection tests: every implemented check must fire on the vulnerable lab and stay silent on the hardened lab."""
from __future__ import annotations

import pytest

from app.collector.snapshot import Snapshot
from app.engine.base import AnalysisContext
from app.engine.registry import all_checks
from app.engine.runner import run_checks

from .builders import hardened_lab, vulnerable_lab, without_modules

EXPECTED = {
    "ADS-ACC-001": {"old.user"}, "ADS-ACC-002": {"adm-alice"}, "ADS-ACC-003": {"nopwd"}, "ADS-ACC-004": {"reversible"},
    "ADS-ACC-005": {"adm-0"}, "ADS-ACC-006": {"unix"}, "ADS-ACC-008": {"Administrator"}, "ADS-ACC-009": {"migrated"},
    "ADS-ACC-010": {"Guest"}, "ADS-KRB-001": {"asrep"}, "ADS-KRB-002": {"svc-sql"}, "ADS-KRB-003": {"APP01"},
    "ADS-KRB-004": {"WEB01"}, "ADS-KRB-005": {"WEB01"}, "ADS-KRB-006": {"DC01"}, "ADS-KRB-007": {"krbtgt"},
    "ADS-KRB-008": {"des"}, "ADS-KRB-009": {"svc-sql"}, "ADS-LDP-001": {"DC01"}, "ADS-LDP-002": {"DC01"},
    "ADS-LDP-003": {"Directory Service"}, "ADS-AUTH-001": {"DC01"}, "ADS-AUTH-002": {"DC01"}, "ADS-AUTH-003": {"DC01"},
    "ADS-AUTH-004": {"DC01"}, "ADS-AUTH-005": {"lab.local"}, "ADS-AUTH-006": {"DC01"}, "ADS-GPO-001": {"Administrator"},
    "ADS-GPO-002": {"Default Domain Policy"}, "ADS-GPO-003": {"Default Domain Policy"}, "ADS-GPO-004": {"Old test GPO"},
    "ADS-GPO-005": {"Default Domain Policy"}, "ADS-ACL-001": {"lab.local"}, "ADS-ACL-002": {"lab.local"},
    "ADS-ACL-003": {"CN=AdminSDHolder"}, "ADS-ACL-004": {"Domain Admins"}, "ADS-ACL-005": {"Workstations"},
    "ADS-ACL-008": {"Workstations"}, "ADS-INF-001": {"DC01"}, "ADS-INF-002": {"XP01"}, "ADS-INF-003": {"lab.local"},
    "ADS-INF-004": {"partner.local"}, "ADS-INF-005": {"lab.local"}, "ADS-INF-006": {"lab.local"},
    "ADS-INF-007": {"dc02.lab.local"}, "ADS-INF-008": {"DC01"}, "ADS-INF-009": {"WS002"}, "ADS-INF-010": {"lab.local"},
    "ADS-INF-011": {"10.9.0.0/24"}, "ADS-PRV-001": {"adm-alice", "svc-sql"}, "ADS-PRV-002": {"adm-alice"},
    "ADS-PRV-003": {"adm-alice"}, "ADS-PRV-004": {"bob"}, "ADS-PRV-005": {"svc-sql"}, "ADS-PRV-006": {"APP01$"},
    "ADS-PRV-007": {"dns-op"}, "ADS-PRV-008": {"ex-admin"}, "ADS-PRV-009": {"helpdesk"}, "ADS-PRV-010": {"adm-alice"},
    "ADS-ACC-007": {"adm-alice"}, "ADS-ACL-006": {"Default Domain Policy"}, "ADS-ACL-007": {"Administrator"},
    # PingCastle gap batch 1
    "ADS-ACC-011": {"noexpire"}, "ADS-ACC-012": {"hidden"}, "ADS-ACC-013": {"LEGACY01"}, "ADS-ACC-014": {"former-admin"},
    "ADS-ACC-015": {"dup"}, "ADS-PRV-011": {"Administrator"}, "ADS-PRV-012": {"adm-alice"},
    "ADS-LDP-004": {"Directory Service"}, "ADS-LDP-005": {"Directory Service"}, "ADS-LDP-006": {"Directory Service"},
    "ADS-LDP-007": {"ANONYMOUS LOGON"}, "ADS-LDP-008": {"Authenticated Users"}, "ADS-AUTH-007": {"DC01"},
    "ADS-AUTH-008": {"DC01"}, "ADS-INF-012": {"OLDPC"}, "ADS-INF-013": {"FROZEN01"}, "ADS-INF-014": {"DC02"},
    "ADS-INF-015": {"DC02"}, "ADS-INF-016": {"lab.local"}, "ADS-INF-017": {"nt4.legacy"}, "ADS-INF-018": {"partner.local"},
    "ADS-INF-019": {"partner.local"}, "ADS-INF-020": {"partner.local"}, "ADS-INF-021": {"DC01"},
    # PingCastle gap batch 2 (GPO content)
    **{f"ADS-GPO-0{n:02d}": {"Workstation Baseline"} for n in (6, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18)},
    "ADS-GPO-007": {"lab.local"},
    # PingCastle gap batch 3 (ADCS)
    "ADS-PKI-001": {"VulnWeb"}, "ADS-PKI-002": {"AnyPurpose"}, "ADS-PKI-003": {"AgentTpl"}, "ADS-PKI-004": {"Editable"},
    "ADS-PKI-005": {"NoSecExt"}, "ADS-PKI-006": {"LAB-CA", "OLD-ROOT"}, "ADS-ACL-010": {"Directory Service"},
    # PingCastle gap batch 4
    "ADS-ACC-016": {"fake"}, "ADS-ACC-017": {"EVIL01"}, "ADS-ACC-018": {"JOINED01"}, "ADS-KRB-010": {"svc-backdoor"},
    "ADS-PRV-013": {"RODC01"}, "ADS-PRV-014": {"RODC01"}, "ADS-PRV-015": {"RODC01"}, "ADS-PRV-016": {"branch-user"},
    "ADS-PRV-017": {"Denied RODC Password Replication Group"}, "ADS-PRV-018": {"krbtgt_99999"}, "ADS-PRV-019": {"adm-alice"},
    "ADS-ACL-011": {"Workstations"}, "ADS-LDP-009": {"Domain Users"}, "ADS-INF-022": {"lab.local"}, "ADS-INF-023": {"lab.local"},
    "ADS-INF-024": {"lab.local"}, "ADS-GPO-019": {"lab.local"}, "ADS-GPO-020": {"Workstation Baseline", "scripted"},
    # PingCastle gap batch 5
    "ADS-ACC-019": {"sc-old"}, "ADS-ACC-020": {"lab.local"}, "ADS-ACC-021": {"LAB$$$"}, "ADS-ACL-012": {"lab.local"},
    "ADS-INF-025": {"OLDCLU"}, "ADS-INF-026": {"AZUREADSSOACC"}, "ADS-INF-027": {"lab.local", "Schema"},
    "ADS-GPO-021": {"Domain Controllers"}, "ADS-GPO-022": {"computer-Display"}, "ADS-GPO-023": {"deploy.ps1"},
}


def _run(data):
    snap = Snapshot.model_validate(data)
    results, summary = run_checks(snap, "test")
    return {r["check_id"]: r for r in results}, summary


@pytest.fixture(scope="module")
def vuln():
    return _run(vulnerable_lab())


@pytest.fixture(scope="module")
def hard():
    return _run(hardened_lab())


def test_every_implemented_check_is_covered_by_a_test():
    implemented = {c.id for c in all_checks() if c.implemented}
    missing = implemented - set(EXPECTED)
    assert not missing, f"Contrôles sans test de détection : {sorted(missing)}"


@pytest.mark.parametrize("check_id,names", sorted(EXPECTED.items()))
def test_detection_on_vulnerable_lab(vuln, check_id, names):
    results, _ = vuln
    r = results[check_id]
    assert r["status"] == "fail", f"{check_id}: {r['status']} {r['message']}"
    found = {o["name"] for o in r["objects"]}
    assert names <= found, f"{check_id}: attendu {names}, trouvé {found}"
    for o in r["objects"]:  # proof requirement: every object carries an attribute and a current value
        assert o["attribute"] and o["current_value"] is not None


def test_no_false_positive_on_hardened_lab(hard):
    results, summary = hard
    failing = {cid: [o["name"] for o in r["objects"]] for cid, r in results.items() if r["status"] == "fail"}
    assert failing == {}, failing
    assert summary["score"] == 100
    errors = {cid: r["message"] for cid, r in results.items() if r["status"] == "error"}
    assert errors == {}


def test_hardened_lab_is_actually_evaluated(hard):
    results, summary = hard
    not_eval = sorted(cid for cid, r in results.items() if r["status"] == "not_evaluated")
    assert not_eval == [], not_eval
    assert results["ADS-ACL-009"]["status"] == "not_implemented"


def test_severity_escalation(vuln):
    results, _ = vuln
    assert results["ADS-ACC-009"]["severity"] == "critical"   # privileged SID in sIDHistory
    assert results["ADS-KRB-002"]["severity"] == "critical"   # privileged kerberoastable account
    assert results["ADS-INF-001"]["severity"] == "critical"   # out of support DC
    assert results["ADS-GPO-005"]["severity"] == "critical"   # min length < 8
    assert results["ADS-ACL-005"]["severity"] == "critical"   # broad principal controls an OU
    assert results["ADS-ACC-012"]["severity"] == "critical"   # hidden membership of Domain Admins via primaryGroupID
    assert results["ADS-ACC-016"]["severity"] == "high"       # UPN collides with a Tier 0 account
    assert results["ADS-ACC-017"]["severity"] == "critical"   # dNSHostName of a DC on a user-created computer
    assert results["ADS-PKI-006"]["severity"] == "high"       # MD5 root + RSA exponent 3
    assert results["ADS-GPO-023"]["severity"] == "critical"   # startup script writable by Authenticated Users


def test_missing_data_never_creates_findings():
    data = without_modules(vulnerable_lab(), "users", "domain_controllers", "acls")
    results, _ = _run(data)
    for cid in ("ADS-ACC-001", "ADS-KRB-001", "ADS-LDP-001", "ADS-ACL-001", "ADS-INF-008"):
        assert results[cid]["status"] == "not_evaluated", cid
        assert results[cid]["objects"] == []


def test_unreachable_dc_is_not_evaluated():
    data = vulnerable_lab()
    for dc in data["domain_controllers"]:
        dc["host"] = {"reachable": False, "error": "WinRM refusé"}
    results, _ = _run(data)
    for cid in ("ADS-LDP-001", "ADS-LDP-002", "ADS-AUTH-001", "ADS-AUTH-002", "ADS-AUTH-004", "ADS-INF-008"):
        assert results[cid]["status"] == "not_evaluated", cid


def test_registry_absent_value_uses_documented_default():
    data = hardened_lab()
    data["domain_controllers"][0]["host"]["registry"]["LDAPServerIntegrity"] = None
    results, _ = _run(data)
    r = results["ADS-LDP-001"]
    assert r["status"] == "fail" and "défaut" in r["objects"][0]["current_value"]


def test_channel_binding_default_on_2025():
    data = hardened_lab()
    data["domain_controllers"][0]["host"]["registry"]["LdapEnforceChannelBinding"] = None
    results, _ = _run(data)
    assert results["ADS-LDP-002"]["status"] == "pass"


def test_entra_connect_account_is_flagged_with_context():
    data = hardened_lab()
    data["acls"][0]["aces"].append({"trustee_sid": "S-1-5-21-1111111111-2222222222-3333333333-1999", "trustee": "LAB\\MSOL_abc123",
                                    "rights": "ExtendedRight", "type": "Allow", "object_type": "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
                                    "is_inherited": False})
    results, _ = _run(data)
    r = results["ADS-ACL-002"]
    assert r["status"] == "fail" and r["objects"][0]["details"]["entra_connect_candidate"] is True


def test_analysis_is_reproducible_with_collection_time():
    snap = Snapshot.model_validate(vulnerable_lab())
    ctx = AnalysisContext(snap)
    assert ctx.now.isoformat().startswith("2026-12-01")


def test_score_and_counts(vuln):
    _, summary = vuln
    assert 0 <= summary["score"] < 40 and summary["risk_level"] == "critical"
    assert summary["counts"]["critical"] > 0
    assert summary["affected_objects"] > 0


def test_adcs_remediation_keeps_flags_and_handles_signed_values():
    from app.engine.checks.adcs import Esc1, to_signed32
    from app.engine.registry import get_check

    snap = Snapshot.model_validate(vulnerable_lab())
    ctx = AnalysisContext(snap)
    results = {r["check_id"]: r for r in run_checks(snap, "t")[0]}
    o = results["ADS-PKI-001"]["objects"][0]
    from app.engine.base import ObjectFinding
    obj = ObjectFinding(**{k: o[k] for k in ("name", "object_type", "distinguished_name", "domain", "sid", "attribute",
                                             "current_value", "recommended_value", "details")})
    step = get_check("ADS-PKI-001")().remediation(obj, ctx)
    assert step.executable and "= 43 }" in step.script and "= 41 }" in step.rollback_script   # 0x29 | 0x2 = 0x2B
    assert to_signed32(0xA6000000) == -1509949440 and to_signed32(0x2B) == 43
    obj.details["schema_version"] = 1
    assert not Esc1().remediation(obj, ctx).executable   # v1 templates cannot be edited: documented procedure


def test_forest_without_pki_is_compliant_not_unknown():
    data = vulnerable_lab()
    data["cert_authorities"], data["cert_templates"], data["cert_stores"] = [], [], []
    results, _ = _run(data)
    for cid in ("ADS-PKI-001", "ADS-PKI-002", "ADS-PKI-006"):
        assert results[cid]["status"] == "pass" and "Aucune autorité" in results[cid]["message"]
    assert results["ADS-PKI-007"]["status"] == "not_implemented"


def test_rodc_checks_never_guess():
    data = vulnerable_lab()
    rodc = next(d for d in data["domain_controllers"] if d["is_read_only"])
    rodc["rodc"] = None                                    # attributes could not be read
    results, _ = _run(data)
    for cid in ("ADS-PRV-013", "ADS-PRV-014", "ADS-PRV-015"):
        assert results[cid]["status"] == "not_evaluated", cid
    assert results["ADS-PRV-018"]["status"] == "not_evaluated"   # no krbtgt link readable: orphans cannot be identified


def test_rodc_removed_leaves_orphan_krbtgt_and_single_writable_dc():
    data = hardened_lab()
    data["domain_controllers"] = [d for d in data["domain_controllers"] if not d["is_read_only"]]
    results, _ = _run(data)
    assert results["ADS-PRV-018"]["status"] == "fail"           # krbtgt_12345 no longer linked to any RODC
    assert results["ADS-PRV-013"]["status"] == "pass" and "Aucun contrôleur" in results["ADS-PRV-013"]["message"]
    data = vulnerable_lab()                                      # DC01 + RODC01: only one writable DC
    results, _ = _run(data)
    assert results["ADS-INF-016"]["status"] == "fail"


def test_fields_from_older_collectors_are_not_evaluated():
    data = hardened_lab()
    del data["domain"]["java_schema"]
    for u in data["users"]:
        del u["mail"]
    results, _ = _run(data)
    assert results["ADS-INF-022"]["status"] == "not_evaluated"
    assert results["ADS-PRV-019"]["status"] == "not_evaluated"


def test_dc_audit_accepts_legacy_policy_and_reports_exact_gaps(vuln):
    results, _ = vuln
    missing = {o["details"]["subcategory_guid"] for o in results["ADS-GPO-021"]["objects"]}
    assert missing == {"{0cce923c-69ae-11d9-bed3-505054503030}", "{0cce9240-69ae-11d9-bed3-505054503030}"}
    from .builders import DDCP_ID, inf_b64
    data = hardened_lab()
    for f in data["gpo_settings"]:
        if f["gpo_id"] == DDCP_ID:   # replace advanced audit with legacy [Event Audit] categories
            f["machine_audit_csv"] = None
            f["gpttmpl"] = inf_b64("[Event Audit]\nAuditAccountLogon = 3\nAuditAccountManage = 1\nAuditDSAccess = 3\n"
                                   "AuditLogonEvents = 3\nAuditPolicyChange = 1\nAuditPrivilegeUse = 3\n")
    results, _ = _run(data)
    assert results["ADS-GPO-021"]["status"] == "pass"


def test_exchange_context_and_special_computers(vuln):
    results, _ = vuln
    r = results["ADS-ACL-001"]
    assert any(o["details"].get("exchange_candidate") for o in r["objects"]) and "Exchange" in r["message"]
    inactive = {o["name"] for o in results["ADS-INF-012"]["objects"]}
    assert not inactive & {"SQLCLU", "OLDCLU", "AZUREADSSOACC"}   # cluster / SSO objects never judged by last logon


def test_file_acls_missing_module_is_not_evaluated():
    results, _ = _run(without_modules(vulnerable_lab(), "file_acls"))
    assert results["ADS-GPO-023"]["status"] == "not_evaluated"
