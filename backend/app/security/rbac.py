"""Role based access control.

Roles are strictly ordered; each role inherits the permissions of the previous one.
Write operations on Active Directory (approve / execute / rollback) are reserved to ``admin``.
"""
from __future__ import annotations

from fastapi import Depends, HTTPException, status

ROLES = ("viewer", "auditor", "operator", "admin")

PERMISSIONS: dict[str, str] = {
    "read": "viewer",
    "scan.run": "auditor",
    "report.export": "auditor",
    "diagnostic.run": "auditor",
    "remediation.plan": "operator",
    "remediation.approve": "admin",
    "remediation.execute": "admin",
    "settings.manage": "admin",
    "users.manage": "admin",
    "audit.read": "admin",
}


def role_allows(role: str, permission: str) -> bool:
    needed = PERMISSIONS[permission]
    return role in ROLES and ROLES.index(role) >= ROLES.index(needed)


def require(permission: str):
    from .auth import get_current_user  # local import to avoid cycle

    def dependency(user=Depends(get_current_user)):
        if not role_allows(user.role, permission):
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Permission « {permission} » refusée pour le rôle {user.role}")
        return user

    return dependency
