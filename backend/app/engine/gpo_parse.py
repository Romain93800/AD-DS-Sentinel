"""Parsers for the Group Policy files collected from SYSVOL (pure functions, no I/O).

* ``GptTmpl.inf`` - security template (INI syntax, usually UTF-16LE with BOM):
  ``[System Access]``, ``[Privilege Rights]``, ``[Group Membership]``, ``[Registry Values]``...
* ``Registry.pol`` - Registry Policy File Format ([MS-GPREG] 2.2.1): the signature ``PReg``,
  version 1, then entries ``[key;value;type;size;data]``. Every delimiter is a UTF-16LE character,
  ``key`` and ``value`` are NUL-terminated UTF-16LE strings, ``type`` and ``size`` are little-endian DWORDs.
"""
from __future__ import annotations

import base64
import binascii
import struct
from dataclasses import dataclass, field
from typing import Any

REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD, REG_MULTI_SZ, REG_QWORD = 1, 2, 3, 4, 7, 11


class PolicyParseError(ValueError):
    pass


def b64(data: str | None) -> bytes | None:
    if not data:
        return None
    try:
        return base64.b64decode(data, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise PolicyParseError(f"base64 invalide : {exc}") from exc


def decode_text(raw: bytes) -> str:
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16-le", errors="replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", errors="replace")
    if len(raw) >= 2 and raw[1:2] == b"\x00":  # UTF-16LE without BOM
        return raw.decode("utf-16-le", errors="replace")
    return raw.decode("utf-8", errors="replace")


def parse_inf(text: str) -> dict[str, list[tuple[str, str]]]:
    """Section name (lower case) -> [(key, value)] in file order. Keys keep their case."""
    sections: dict[str, list[tuple[str, str]]] = {}
    current: list[tuple[str, str]] | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = sections.setdefault(line[1:-1].strip().lower(), [])
            continue
        if current is None or "=" not in line:
            continue
        key, value = line.split("=", 1)
        current.append((key.strip(), value.strip()))
    return sections


@dataclass
class PolEntry:
    key: str          # e.g. Software\Policies\Microsoft\Windows NT\DNSClient (HKLM implied for Machine\Registry.pol)
    value: str        # value name; "**del.X" / "**DeleteValues" ... are deletion directives
    type: int
    data: Any


def _read_wstr(buf: bytes, pos: int) -> tuple[str, int]:
    end = pos
    while end + 1 < len(buf) and buf[end:end + 2] != b"\x00\x00":
        end += 2
    if end + 1 >= len(buf):
        raise PolicyParseError("chaîne non terminée")
    return buf[pos:end].decode("utf-16-le", errors="replace"), end + 2


def _expect(buf: bytes, pos: int, char: str) -> int:
    if buf[pos:pos + 2] != char.encode("utf-16-le"):
        raise PolicyParseError(f"délimiteur « {char} » attendu à l'octet {pos}")
    return pos + 2


def _decode_data(t: int, data: bytes) -> Any:
    if t in (REG_SZ, REG_EXPAND_SZ):
        return data.decode("utf-16-le", errors="replace").rstrip("\x00")
    if t == REG_MULTI_SZ:
        return [s for s in data.decode("utf-16-le", errors="replace").split("\x00") if s]
    if t == REG_DWORD and len(data) >= 4:
        return struct.unpack_from("<I", data)[0]
    if t == REG_QWORD and len(data) >= 8:
        return struct.unpack_from("<Q", data)[0]
    return data.hex()


def parse_pol(raw: bytes) -> list[PolEntry]:
    if len(raw) < 8 or raw[:4] != b"PReg":
        raise PolicyParseError("signature PReg absente")
    (version,) = struct.unpack_from("<I", raw, 4)
    if version != 1:
        raise PolicyParseError(f"version Registry.pol non prise en charge : {version}")
    entries: list[PolEntry] = []
    pos = 8
    while pos < len(raw):
        pos = _expect(raw, pos, "[")
        key, pos = _read_wstr(raw, pos)
        pos = _expect(raw, pos, ";")
        value, pos = _read_wstr(raw, pos)
        pos = _expect(raw, pos, ";")
        if pos + 4 > len(raw):
            raise PolicyParseError("type tronqué")
        (rtype,) = struct.unpack_from("<I", raw, pos)
        pos = _expect(raw, pos + 4, ";")
        if pos + 4 > len(raw):
            raise PolicyParseError("taille tronquée")
        (size,) = struct.unpack_from("<I", raw, pos)
        pos = _expect(raw, pos + 4, ";")
        if pos + size > len(raw):
            raise PolicyParseError("données tronquées")
        data = raw[pos:pos + size]
        pos = _expect(raw, pos + size, "]")
        entries.append(PolEntry(key=key, value=value, type=rtype, data=_decode_data(rtype, data)))
    return entries


def build_pol(entries: list[tuple[str, str, int, bytes]]) -> bytes:
    """Serialise entries to Registry.pol (used by tests to build fixtures)."""
    out = bytearray(b"PReg" + struct.pack("<I", 1))
    for key, value, rtype, data in entries:
        out += "[".encode("utf-16-le") + (key + "\x00").encode("utf-16-le") + ";".encode("utf-16-le")
        out += (value + "\x00").encode("utf-16-le") + ";".encode("utf-16-le")
        out += struct.pack("<I", rtype) + ";".encode("utf-16-le") + struct.pack("<I", len(data)) + ";".encode("utf-16-le")
        out += data + "]".encode("utf-16-le")
    return bytes(out)


@dataclass
class ParsedGpo:
    gpo_id: str
    name: str
    dn: str | None
    active: bool                       # enabled link AND computer settings enabled
    links: list[str]                   # DNs of enabled link targets
    inf: dict[str, list[tuple[str, str]]] = field(default_factory=dict)
    pol: list[PolEntry] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def inf_values(self, section: str) -> list[tuple[str, str]]:
        return self.inf.get(section.lower(), [])

    def inf_get(self, section: str, key: str) -> str | None:
        for k, v in self.inf_values(section):
            if k.lower() == key.lower():
                return v
        return None

    def registry_value(self, path: str) -> Any:
        """Value of a machine registry setting defined by this GPO (None if not set).

        ``path`` = full key path + value name without hive, e.g.
        ``Software\\Policies\\Microsoft\\Windows NT\\DNSClient\\EnableMulticast``. Both sources are searched:
        Registry.pol (administrative templates) and GptTmpl [Registry Values] (security options, ``MACHINE\\`` prefix).
        """
        want = path.lower()
        found = None
        for e in self.pol:
            if f"{e.key}\\{e.value}".lower() == want:
                found = e.data
        for k, v in self.inf_values("Registry Values"):
            name = k[8:] if k.upper().startswith("MACHINE\\") else k
            if name.lower() == want:
                found = inf_registry_data(v)
        return found

    def pol_values_under(self, key: str) -> list[PolEntry]:
        want = key.lower()
        return [e for e in self.pol if e.key.lower() == want and not e.value.startswith("**")]


def inf_registry_data(v: str) -> Any:
    """GptTmpl [Registry Values] data: ``<type>,<value>`` -> int for REG_DWORD, text otherwise."""
    rtype, _, data = v.partition(",")
    try:
        t = int(rtype)
    except ValueError:
        return v
    if t == REG_DWORD:
        try:
            return int(data)
        except ValueError:
            return data
    return data.strip().strip('"')


def split_principals(value: str) -> list[str]:
    """``*S-1-5-32-544,*S-1-5-11,Domain Users`` -> ['S-1-5-32-544', 'S-1-5-11', 'Domain Users']."""
    return [p.strip().lstrip("*") for p in value.split(",") if p.strip()]
