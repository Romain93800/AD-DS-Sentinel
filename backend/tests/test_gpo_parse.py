"""Group Policy file parsers (GptTmpl.inf, Registry.pol)."""
from __future__ import annotations

import struct

import pytest

from app.engine.gpo_parse import (REG_DWORD, REG_MULTI_SZ, REG_SZ, ParsedGpo, PolicyParseError, build_pol, decode_text,
                                  inf_registry_data, parse_inf, parse_pol, split_principals)


def _dword(n):
    return struct.pack("<I", n)


def test_registry_pol_roundtrip_and_types():
    raw = build_pol([
        (r"Software\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast", REG_DWORD, _dword(0)),
        (r"Software\Policies\Microsoft\Windows\WindowsUpdate", "WUServer", REG_SZ, "http://wsus:8530\x00".encode("utf-16-le")),
        (r"Software\Test", "Multi", REG_MULTI_SZ, "a\x00b\x00\x00".encode("utf-16-le")),
        (r"Software\Test", "**del.Old", REG_SZ, b"\x00\x00"),
    ])
    entries = parse_pol(raw)
    assert [(e.value, e.data) for e in entries] == [("EnableMulticast", 0), ("WUServer", "http://wsus:8530"),
                                                    ("Multi", ["a", "b"]), ("**del.Old", "")]
    g = ParsedGpo("x", "GPO", None, True, ["DC=lab,DC=local"], pol=entries)
    assert g.registry_value(r"software\policies\microsoft\windows nt\dnsclient\enablemulticast") == 0
    assert [e.value for e in g.pol_values_under(r"Software\Test")] == ["Multi"]   # deletion directives ignored


@pytest.mark.parametrize("raw,msg", [
    (b"XXXX\x01\x00\x00\x00", "signature"),
    (b"PReg\x02\x00\x00\x00", "version"),
    (build_pol([("K", "V", REG_DWORD, _dword(1))])[:-4], "tronqu"),
    (b"PReg\x01\x00\x00\x00" + "{".encode("utf-16-le"), "délimiteur"),
])
def test_registry_pol_rejects_malformed_files(raw, msg):
    with pytest.raises(PolicyParseError, match=msg):
        parse_pol(raw)


def test_gpttmpl_parsing_utf16_bom_and_registry_values():
    text = "[Unicode]\r\nUnicode=yes\r\n[Registry Values]\r\nMACHINE\\System\\CurrentControlSet\\Control\\Lsa\\NoLMHash=4,0\r\n" \
           "MACHINE\\Software\\X\\Name=1,\"quoted\"\r\n[Privilege Rights]\r\nSeDebugPrivilege = *S-1-5-32-544,*S-1-5-11\r\n"
    raw = b"\xff\xfe" + text.encode("utf-16-le")
    inf = parse_inf(decode_text(raw))
    g = ParsedGpo("x", "GPO", None, True, [], inf=inf)
    assert g.registry_value(r"System\CurrentControlSet\Control\Lsa\NoLMHash") == 0
    assert g.registry_value(r"Software\X\Name") == "quoted"
    assert split_principals(g.inf_get("privilege rights", "sedebugprivilege")) == ["S-1-5-32-544", "S-1-5-11"]
    assert inf_registry_data("4,notanumber") == "notanumber"


def test_utf8_and_bomless_utf16_text():
    assert decode_text("[A]\nx=1".encode("utf-8")) == "[A]\nx=1"
    assert decode_text("[A]".encode("utf-16-le")) == "[A]"


def test_broken_gpo_file_is_reported_not_silently_ignored():
    from app.collector.snapshot import Snapshot
    from app.engine.runner import run_checks

    from .builders import hardened_lab
    data = hardened_lab()
    data["gpo_settings"][0]["machine_registry_pol"] = "UFJlZwIAAAA="   # 'PReg' version 2
    results = {r["check_id"]: r for r in run_checks(Snapshot.model_validate(data), "t")[0]}
    r = results["ADS-GPO-008"]
    assert r["status"] == "pass" and "illisible" in (r["message"] or "")
    assert "Registry.pol" in str(r["evidence"]["unreadable"])
    # the setting carried by the unreadable file is no longer visible -> reported as missing, never as compliant
    assert results["ADS-GPO-006"]["status"] == "fail"
