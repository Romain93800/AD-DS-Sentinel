"""PowerShell injection protection.

Remediation scripts are built from fixed templates. Every dynamic value is:
1. validated against a strict pattern for its kind (DN, SID, GUID, host name, ...), and
2. emitted only as a single-quoted PowerShell literal, where no expansion happens and
   the only special character is the quote itself (doubled).

PowerShell also treats the Unicode quotes U+2018..U+201B as single quotes; they are
rejected outright, as are control characters (newlines would allow statement injection
in comments).
"""
from __future__ import annotations

import re

_FORBIDDEN = re.compile(r"[\x00-\x1f\x7f‘’‚‛]")

PATTERNS: dict[str, re.Pattern[str]] = {
    "dn": re.compile(r"^(?:(?:CN|OU|DC|O|L)=(?:[^,\\]|\\.)+)(?:,(?:CN|OU|DC|O|L)=(?:[^,\\]|\\.)+)*$", re.I),
    "sid": re.compile(r"^S-1-\d{1,2}(?:-\d{1,10}){1,14}$"),
    "guid": re.compile(r"^\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?$"),
    "hostname": re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}))*$"),
    "domain": re.compile(r"^(?=.{1,253}$)[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*$"),
    "sam": re.compile(r"^[^\"/\\\[\]:;|=,+*?<>@]{1,256}$"),
    "attribute": re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,127}$"),
    "zone": re.compile(r"^[A-Za-z0-9_.-]{1,253}$"),
    "name": re.compile(r"^[^\"`$]{1,256}$"),  # display names (GPO, trustees): still quoted, extra caution
    "dsheuristics": re.compile(r"^[0-9A-Za-z]{0,32}$"),
    "spn": re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._:-]+(?:/[A-Za-z0-9._-]+)?$"),
    "service": re.compile(r"^[A-Za-z0-9_-]{1,64}$"),
    "rights": re.compile(r"^[A-Za-z]+(?:, [A-Za-z]+)*$"),
    "subnet": re.compile(r"^[0-9A-Fa-f:.]{2,39}/\d{1,3}$"),
    "path": re.compile(r"^[^\"<>|?*]{1,1024}$"),
}


class UnsafeValue(ValueError):
    pass


def validate(value: str, kind: str) -> str:
    if not isinstance(value, str):
        raise UnsafeValue(f"{kind}: valeur non textuelle")
    if _FORBIDDEN.search(value):
        raise UnsafeValue(f"{kind}: caractère interdit dans {value!r}")
    pattern = PATTERNS[kind]
    if not pattern.match(value):
        raise UnsafeValue(f"{kind}: valeur invalide {value!r}")
    return value


def q(value: str, kind: str) -> str:
    """Validated single-quoted PowerShell literal."""
    validate(value, kind)
    return "'" + value.replace("'", "''") + "'"


def is_valid(value: str, kind: str) -> bool:
    try:
        validate(value, kind)
        return True
    except UnsafeValue:
        return False


def comment_safe(text: str) -> str:
    """Text safe to put after '#' on a single line (no newline, no block-comment terminator)."""
    return _FORBIDDEN.sub(" ", text).replace("#>", "# >")
