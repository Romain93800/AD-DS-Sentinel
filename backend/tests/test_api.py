"""End-to-end API tests: setup, RBAC, snapshot import, findings, remediation workflow, reports, audit chain."""
from __future__ import annotations

import io
import json

import pytest
from fastapi.testclient import TestClient

from app.main import create_app

from .builders import hardened_lab, vulnerable_lab

ADMIN_PWD = "Adm1n-Passw0rd!x"


@pytest.fixture(scope="module")
def client():
    with TestClient(create_app()) as c:
        yield c


def auth(token):
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(scope="module")
def tokens(client):
    assert client.get("/api/auth/status").json()["setup_required"] is True
    r = client.post("/api/auth/setup", json={"username": "admin", "password": ADMIN_PWD})
    assert r.status_code == 200, r.text
    admin = r.json()["token"]
    assert client.post("/api/auth/setup", json={"username": "second", "password": ADMIN_PWD}).status_code == 409
    out = {"admin": admin}
    for name, role in (("viewer1", "viewer"), ("auditor1", "auditor"), ("operator1", "operator"), ("admin2", "admin")):
        r = client.post("/api/users", json={"username": name, "password": "Str0ng-Passw0rd!", "role": role}, headers=auth(admin))
        assert r.status_code == 200, r.text
        out[role if role != "admin" else "admin2"] = client.post(
            "/api/auth/login", json={"username": name, "password": "Str0ng-Passw0rd!"}).json()["token"]
    return out


def _import(client, token, data, label="lab"):
    raw = json.dumps(data).encode()
    return client.post("/api/scans/import", headers=auth(token), files={"file": ("snap.json", io.BytesIO(raw), "application/json")},
                       data={"label": label})


def test_requires_authentication(client):
    assert client.get("/api/dashboard").status_code == 401
    assert client.get("/api/dashboard", headers=auth("garbage")).status_code == 401


def test_weak_password_rejected(client, tokens):
    r = client.post("/api/users", json={"username": "weak", "password": "aaaaaaaaaaaa", "role": "viewer"}, headers=auth(tokens["admin"]))
    assert r.status_code == 422


def test_empty_dashboard_shows_no_fake_data(client, tokens):
    d = client.get("/api/dashboard", headers=auth(tokens["viewer"])).json()
    assert d["scan"] is None and d["history"] == []


def test_rbac_viewer_cannot_import(client, tokens):
    assert _import(client, tokens["viewer"], vulnerable_lab()).status_code == 403


def test_invalid_snapshot_rejected(client, tokens):
    r = client.post("/api/scans/import", headers=auth(tokens["auditor"]), files={"file": ("x.json", io.BytesIO(b"{oops"), "application/json")})
    assert r.status_code == 422
    bad = vulnerable_lab()
    bad["schema_version"] = "9.0"
    assert _import(client, tokens["auditor"], bad).status_code == 422


def test_live_scan_unavailable_without_powershell(client, tokens):
    r = client.post("/api/scans", headers=auth(tokens["auditor"]))
    assert r.status_code == 503 and "snapshot" in r.json()["detail"]


@pytest.fixture(scope="module")
def scans(client, tokens):
    old = hardened_lab()
    old["collector"]["started_at"] = old["collector"]["finished_at"] = "2026-10-01T10:00:00+00:00"
    a = _import(client, tokens["auditor"], old, "durci").json()
    b = _import(client, tokens["auditor"], vulnerable_lab(), "vulnérable").json()
    assert a["status"] == b["status"] == "completed"
    return a, b


def test_import_and_dashboard(client, tokens, scans):
    _, b = scans
    d = client.get("/api/dashboard", headers=auth(tokens["viewer"])).json()
    assert d["scan"]["id"] == b["id"] and d["scan"]["score"] < 40
    assert len(d["top_risks"]) == 10 and len(d["history"]) == 2
    assert d["top_risks"][0]["severity"] == "critical"


def test_findings_detail_and_objects(client, tokens, scans):
    _, b = scans
    fl = client.get(f"/api/findings?scan_id={b['id']}", headers=auth(tokens["viewer"])).json()["findings"]
    ldap = next(f for f in fl if f["check_id"] == "ADS-LDP-001")
    det = client.get(f"/api/findings/{ldap['id']}", headers=auth(tokens["viewer"])).json()
    assert det["check"]["recommendation"] and det["evidence"]["snapshot_sha256"]
    assert det["objects"][0]["name"] == "DC01" and det["objects"][0]["recommended_value"] == "2"
    objs = client.get(f"/api/objects?scan_id={b['id']}&search=svc-sql", headers=auth(tokens["viewer"])).json()
    assert objs["total"] >= 3


def test_checks_catalogue_and_discovery(client, tokens, scans):
    cat = client.get("/api/checks", headers=auth(tokens["viewer"])).json()
    from app.engine.registry import all_checks
    assert len(cat["checks"]) == len(all_checks()) > 63
    assert any(c["id"] == "ADS-ACL-009" and not c["implemented"] for c in cat["checks"])
    disc = client.get("/api/discovery", headers=auth(tokens["viewer"])).json()
    assert disc["domain"]["dns_root"] == "lab.local" and disc["domain_controllers"][0]["name"] == "DC01"


def test_compare(client, tokens, scans):
    a, b = scans
    c = client.get(f"/api/scans/compare?a={a['id']}&b={b['id']}", headers=auth(tokens["viewer"])).json()
    assert c["score_delta"] < 0 and len(c["new"]) > 40 and c["resolved"] == []


def _plan(client, tokens, scan_id, check_ids):
    fl = client.get(f"/api/findings?scan_id={scan_id}", headers=auth(tokens["viewer"])).json()["findings"]
    ids = [f["id"] for f in fl if f["check_id"] in check_ids]
    return client.post("/api/remediation/plans", headers=auth(tokens["operator"]),
                       json={"scan_id": scan_id, "finding_ids": ids, "name": "Plan test"})


def test_remediation_workflow_with_safety_gates(client, tokens, scans):
    _, b = scans
    assert _plan(client, {"operator": tokens["auditor"], "viewer": tokens["viewer"]}, b["id"], {"ADS-KRB-001"}).status_code == 403
    r = _plan(client, tokens, b["id"], {"ADS-KRB-001", "ADS-KRB-007", "ADS-AUTH-005"})
    assert r.status_code == 200, r.text
    plan = r.json()
    acts = {a["check_id"]: a for a in plan["actions"]}
    assert acts["ADS-KRB-007"]["executable"] is False          # krbtgt reset = manual procedure
    asrep = acts["ADS-KRB-001"]
    full = client.get(f"/api/remediation/actions/{asrep['id']}", headers=auth(tokens["viewer"])).json()
    assert "Set-ADAccountControl" in full["script"] and "DoesNotRequirePreAuth $false" in full["script"]
    assert "DoesNotRequirePreAuth $true" in full["rollback_script"] and full["explanation"]

    # operator cannot approve; four-eyes: requester cannot approve own action
    assert client.post(f"/api/remediation/actions/{asrep['id']}/decision", json={"approve": True},
                       headers=auth(tokens["operator"])).status_code == 403
    r = client.post(f"/api/remediation/actions/{asrep['id']}/decision", json={"approve": True}, headers=auth(tokens["admin"]))
    assert r.status_code == 200 and r.json()["status"] == "approved"

    # analysis mode (default): execution refused server side
    r = client.post(f"/api/remediation/actions/{asrep['id']}/execute", json={"confirmation": f"ACTION-{asrep['id']}"},
                    headers=auth(tokens["admin"]))
    assert r.status_code == 403 and "analysis" in r.json()["detail"]

    # controlled mode: wrong confirmation refused; then PowerShell unavailable -> failed, never "succeeded"
    assert client.put("/api/settings", json={"remediation_mode": "controlled"}, headers=auth(tokens["admin"])).status_code == 200
    r = client.post(f"/api/remediation/actions/{asrep['id']}/execute", json={"confirmation": "yes"}, headers=auth(tokens["admin"]))
    assert r.status_code == 400
    r = client.post(f"/api/remediation/actions/{asrep['id']}/execute", json={"confirmation": f"ACTION-{asrep['id']}"},
                    headers=auth(tokens["admin"]))
    assert r.status_code == 200 and r.json()["status"] == "failed" and "PowerShell" in r.json()["error"]

    # manual procedure can never be executed
    manual = acts["ADS-KRB-007"]
    client.post(f"/api/remediation/actions/{manual['id']}/decision", json={"approve": True}, headers=auth(tokens["admin"]))
    r = client.post(f"/api/remediation/actions/{manual['id']}/execute", json={"confirmation": f"ACTION-{manual['id']}"},
                    headers=auth(tokens["admin"]))
    assert r.status_code == 400
    client.put("/api/settings", json={"remediation_mode": "analysis"}, headers=auth(tokens["admin"]))

    script = client.get(f"/api/remediation/plans/{plan['id']}/script", headers=auth(tokens["operator"]))
    assert script.status_code == 200 and "$ADSAction_" in script.text and "#Requires" not in script.text


def test_scan_with_plans_cannot_be_deleted(client, tokens, scans):
    _, b = scans
    assert client.delete(f"/api/scans/{b['id']}", headers=auth(tokens["admin"])).status_code == 409


def test_reports(client, tokens, scans):
    _, b = scans
    h = client.get(f"/api/reports/{b['id']}/technical", headers=auth(tokens["auditor"]))
    assert h.status_code == 200 and "ADS-LDP-001" in h.text and "Comparaison" in h.text
    e = client.get(f"/api/reports/{b['id']}/executive", headers=auth(tokens["auditor"]))
    assert e.status_code == 200 and "Principaux risques" in e.text
    c = client.get(f"/api/reports/{b['id']}/csv", headers=auth(tokens["auditor"]))
    assert c.status_code == 200 and "ADS-KRB-001" in c.text
    j = client.get(f"/api/reports/{b['id']}/json?redact=true", headers=auth(tokens["auditor"])).json()
    assert j["redacted"] and "S-1-5-21-1111111111" not in json.dumps(j)
    assert client.get(f"/api/reports/{b['id']}/json", headers=auth(tokens["viewer"])).status_code == 403


def test_settings_validation(client, tokens):
    assert client.put("/api/settings", json={"thresholds": {"unknown": 5}}, headers=auth(tokens["admin"])).status_code == 422
    assert client.put("/api/settings", json={"collector": {"server": "dc01; rm"}}, headers=auth(tokens["admin"])).status_code == 422
    assert client.put("/api/settings", json={"remediation_mode": "controlled"}, headers=auth(tokens["operator"])).status_code == 403


def test_audit_chain_is_valid_and_complete(client, tokens, scans):
    a = client.get("/api/audit", headers=auth(tokens["admin"])).json()
    assert a["chain_valid"] is True
    actions = {e["action"] for e in a["entries"]}
    assert {"auth.setup", "scan.import", "remediation.plan.create", "remediation.approve",
            "remediation.execute.start", "remediation.execute.end", "settings.update"} <= actions
    assert client.get("/api/audit", headers=auth(tokens["operator"])).status_code == 403


def test_audit_tampering_is_detected(client, tokens):
    from app.db import get_sessionmaker
    from app.models import AuditLog
    db = get_sessionmaker()()
    e = db.get(AuditLog, 2)
    e.details = {"forged": True}
    db.commit()
    db.close()
    a = client.get("/api/audit", headers=auth(tokens["admin"])).json()
    assert a["chain_valid"] is False and a["first_broken_id"] == 2


def test_login_lockout(client, tokens):
    for _ in range(5):
        client.post("/api/auth/login", json={"username": "viewer1", "password": "wrong-password"})
    r = client.post("/api/auth/login", json={"username": "viewer1", "password": "Str0ng-Passw0rd!"})
    assert r.status_code == 401
