"""Check registry: every check class decorated with @register is part of the catalogue."""
from __future__ import annotations

from .base import Check

_REGISTRY: dict[str, type[Check]] = {}


def register(cls: type[Check]) -> type[Check]:
    if cls.id in _REGISTRY:
        raise ValueError(f"Identifiant de contrôle dupliqué : {cls.id}")
    _REGISTRY[cls.id] = cls
    return cls


def _load() -> None:
    from .checks import accounts, adcs, gpo, gpo_settings, rodc, infrastructure, kerberos, ldap_auth, permissions, privileged  # noqa: F401


def all_checks() -> list[type[Check]]:
    if not _REGISTRY:
        _load()
    return sorted(_REGISTRY.values(), key=lambda c: c.id)


def get_check(check_id: str) -> type[Check] | None:
    if not _REGISTRY:
        _load()
    return _REGISTRY.get(check_id)
