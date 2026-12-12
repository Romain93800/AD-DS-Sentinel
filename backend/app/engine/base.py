"""Check framework.

A check is a pure function of an :class:`AnalysisContext` (built from a snapshot).
It never performs I/O. Every failing outcome must carry the affected objects and the
raw values that prove the issue.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import IntFlag
from functools import cached_property
from typing import Any, ClassVar, Literal

from ..collector.snapshot import Computer, Snapshot, User
from .gpo_parse import ParsedGpo, PolicyParseError, b64, decode_text, parse_inf, parse_pol

Severity = Literal["critical", "high", "medium", "low", "info"]
Status = Literal["fail", "pass", "not_evaluated", "error", "not_implemented"]

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

CATEGORIES = {
    "accounts": "Sécurité des comptes",
    "kerberos": "Kerberos",
    "ldap_auth": "LDAP et authentification",
    "gpo": "Stratégies de groupe",
    "permissions": "Permissions Active Directory",
    "infrastructure": "Infrastructure",
    "privileged": "Comptes et groupes privilégiés",
    "adcs": "Services de certificats (ADCS)",
}


class UAC(IntFlag):
    """userAccountControl flags (MS-ADTS 2.2.16)."""
    SCRIPT = 0x1
    ACCOUNTDISABLE = 0x2
    HOMEDIR_REQUIRED = 0x8
    LOCKOUT = 0x10
    PASSWD_NOTREQD = 0x20
    PASSWD_CANT_CHANGE = 0x40
    ENCRYPTED_TEXT_PWD_ALLOWED = 0x80
    NORMAL_ACCOUNT = 0x200
    INTERDOMAIN_TRUST_ACCOUNT = 0x800
    WORKSTATION_TRUST_ACCOUNT = 0x1000
    SERVER_TRUST_ACCOUNT = 0x2000
    DONT_EXPIRE_PASSWORD = 0x10000
    SMARTCARD_REQUIRED = 0x40000
    TRUSTED_FOR_DELEGATION = 0x80000
    NOT_DELEGATED = 0x100000
    USE_DES_KEY_ONLY = 0x200000
    DONT_REQ_PREAUTH = 0x400000
    PASSWORD_EXPIRED = 0x800000
    TRUSTED_TO_AUTH_FOR_DELEGATION = 0x1000000
    PARTIAL_SECRETS_ACCOUNT = 0x4000000


def has_flag(uac: int | None, flag: UAC) -> bool:
    return bool((uac or 0) & flag)


# Privileged groups collected by the collector (key -> RID or well-known SID)
PRIVILEGED_GROUP_KEYS = {
    "enterprise_admins": "Enterprise Admins",
    "domain_admins": "Domain Admins",
    "schema_admins": "Schema Admins",
    "administrators": "Administrators",
    "account_operators": "Account Operators",
    "server_operators": "Server Operators",
    "backup_operators": "Backup Operators",
    "print_operators": "Print Operators",
    "dns_admins": "DnsAdmins",
    "group_policy_creator_owners": "Group Policy Creator Owners",
    "key_admins": "Key Admins",
    "enterprise_key_admins": "Enterprise Key Admins",
    "domain_controllers": "Domain Controllers",
    "read_only_domain_controllers": "Read-only Domain Controllers",
    "protected_users": "Protected Users",
}
# Groups whose members are Tier 0 (direct domain compromise)
TIER0_GROUP_KEYS = ("enterprise_admins", "domain_admins", "schema_admins", "administrators",
                    "account_operators", "server_operators", "backup_operators", "print_operators",
                    "key_admins", "enterprise_key_admins")
# Groups that legitimately contain computer accounts
MACHINE_GROUP_KEYS = ("domain_controllers", "read_only_domain_controllers")

# Well-known SIDs considered legitimate holders of control rights
WELL_KNOWN_PRIVILEGED_SIDS = {
    "S-1-5-18": "SYSTEM",
    "S-1-5-32-544": "BUILTIN\\Administrators",
    "S-1-5-9": "Enterprise Domain Controllers",
    "S-1-3-0": "CREATOR OWNER",
    "S-1-5-10": "SELF",
    # Builtin operator groups are Tier 0 by design (their membership is reported by ADS-PRV-004)
    "S-1-5-32-548": "BUILTIN\\Account Operators",
    "S-1-5-32-549": "BUILTIN\\Server Operators",
    "S-1-5-32-550": "BUILTIN\\Print Operators",
    "S-1-5-32-551": "BUILTIN\\Backup Operators",
}
PRIVILEGED_DOMAIN_RIDS = {512: "Domain Admins", 516: "Domain Controllers", 518: "Schema Admins",
                          519: "Enterprise Admins", 498: "Enterprise Read-only Domain Controllers",
                          521: "Read-only Domain Controllers", 526: "Key Admins", 527: "Enterprise Key Admins",
                          500: "Administrator"}
# Broad principals: any control right granted to them is exploitable by every user
BROAD_SIDS = {
    "S-1-1-0": "Everyone",
    "S-1-5-7": "Anonymous Logon",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-32-545": "BUILTIN\\Users",
    "S-1-5-32-554": "Pre-Windows 2000 Compatible Access",
}
BROAD_DOMAIN_RIDS = {513: "Domain Users", 515: "Domain Computers", 514: "Domain Guests"}


def sid_rid(sid: str | None) -> int | None:
    if not sid:
        return None
    try:
        return int(sid.rsplit("-", 1)[1])
    except (IndexError, ValueError):
        return None


@dataclass
class ObjectFinding:
    name: str
    object_type: str
    distinguished_name: str | None = None
    domain: str | None = None
    sid: str | None = None
    attribute: str | None = None
    current_value: Any = None
    recommended_value: Any = None
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class CheckOutcome:
    status: Status
    objects: list[ObjectFinding] = field(default_factory=list)
    message: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    severity_override: Severity | None = None  # e.g. escalate when privileged accounts are involved


@dataclass
class RemediationStep:
    title: str
    script: str
    risk: Severity
    executable: bool = True
    rollback_script: str | None = None
    verification_script: str | None = None
    explanation: list[dict[str, str]] = field(default_factory=list)  # [{command, explanation}]
    prerequisites: list[str] = field(default_factory=list)
    changes: list[dict[str, Any]] = field(default_factory=list)  # [{object, attribute, before, after}]


class AnalysisContext:
    """Snapshot + derived indexes + user-configurable thresholds."""

    def __init__(self, snapshot: Snapshot, settings: dict[str, Any] | None = None):
        self.snapshot = snapshot
        self.settings = {**DEFAULT_THRESHOLDS, **(settings or {})}
        ts = snapshot.collector.finished_at or snapshot.collector.started_at
        # Reference time = collection time, so re-analysing an old snapshot is reproducible
        self.now: datetime = ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)

    @property
    def domain(self):
        return self.snapshot.domain

    @property
    def domain_name(self) -> str:
        return self.snapshot.domain.dns_root if self.snapshot.domain else ""

    @property
    def domain_sid(self) -> str:
        return self.snapshot.domain.sid if self.snapshot.domain else ""

    def days_since(self, when: datetime | None) -> float | None:
        if when is None:
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        return (self.now - when) / timedelta(days=1)

    @cached_property
    def groups_by_key(self):
        return {g.key: g for g in self.snapshot.privileged_groups}

    @cached_property
    def users_by_dn(self) -> dict[str, User]:
        return {u.dn.lower(): u for u in self.snapshot.users}

    @cached_property
    def users_by_sid(self) -> dict[str, User]:
        return {u.sid: u for u in self.snapshot.users}

    @cached_property
    def computers_by_dn(self) -> dict[str, Computer]:
        return {c.dn.lower(): c for c in self.snapshot.computers}

    @cached_property
    def dc_computer_dns(self) -> set[str]:
        dns = {dc.computer_dn.lower() for dc in self.snapshot.domain_controllers if dc.computer_dn}
        for c in self.snapshot.computers:
            if has_flag(c.uac, UAC.SERVER_TRUST_ACCOUNT) or c.primary_group_id in (516, 521):
                dns.add(c.dn.lower())
        return dns

    @cached_property
    def tier0_member_paths(self) -> dict[str, list[tuple[str, list[str]]]]:
        """member DN (lower) -> [(group key, nesting path)] for Tier 0 groups."""
        out: dict[str, list[tuple[str, list[str]]]] = {}
        for key in TIER0_GROUP_KEYS:
            g = self.groups_by_key.get(key)
            if not g:
                continue
            for m in g.effective_members:
                out.setdefault(m.dn.lower(), []).append((key, m.path))
        return out

    @cached_property
    def privileged_sids(self) -> set[str]:
        """SIDs of Tier 0 groups and of their effective members."""
        sids = set(WELL_KNOWN_PRIVILEGED_SIDS)
        for rid in PRIVILEGED_DOMAIN_RIDS:
            sids.add(f"{self.domain_sid}-{rid}")
        for key in TIER0_GROUP_KEYS + MACHINE_GROUP_KEYS:
            g = self.groups_by_key.get(key)
            if g:
                sids.add(g.sid)
                sids.update(m.sid for m in g.effective_members if m.sid)
                # groups nested directly in a Tier 0 group are Tier 0 as well
                sids.update(m.sid for m in g.direct_members if m.sid and (m.object_class or "") == "group")
        # Enterprise Admins / Schema Admins live in the forest root domain
        for g in self.snapshot.privileged_groups:
            if g.key in TIER0_GROUP_KEYS:
                sids.add(g.sid)
        return sids

    @cached_property
    def parsed_gpos(self) -> list[ParsedGpo]:
        """GPO policy files parsed once; ``active`` = at least one enabled link and computer settings enabled."""
        gpos = {g.id.lower(): g for g in self.snapshot.gpos}
        out = []
        for f in self.snapshot.gpo_settings:
            g = gpos.get(f.gpo_id.lower())
            links = [lk.target_dn for lk in g.links if lk.enabled] if g else []
            active = bool(g and links and (g.status or "AllSettingsEnabled") not in ("AllSettingsDisabled", "ComputerSettingsDisabled"))
            pg = ParsedGpo(gpo_id=f.gpo_id.lower(), name=g.name if g else "{" + f.gpo_id + "}", dn=g.dn if g else None,
                           active=active, links=links)
            try:
                if f.gpttmpl:
                    pg.inf = parse_inf(decode_text(b64(f.gpttmpl) or b""))
            except PolicyParseError as exc:
                pg.errors.append(f"GptTmpl.inf : {exc}")
            try:
                if f.machine_registry_pol:
                    pg.pol = parse_pol(b64(f.machine_registry_pol) or b"")
            except PolicyParseError as exc:
                pg.errors.append(f"Registry.pol : {exc}")
            out.append(pg)
        return out

    @cached_property
    def dc_ou_dn(self) -> str:
        return f"OU=Domain Controllers,{self.domain.distinguished_name}".lower() if self.domain else ""

    def is_tier0(self, dn: str | None = None, sid: str | None = None) -> bool:
        if dn and dn.lower() in self.tier0_member_paths:
            return True
        if sid and sid in self.privileged_sids:
            return True
        return False

    def is_privileged_user(self, u: User) -> bool:
        return self.is_tier0(u.dn, u.sid) or (u.admin_count == 1 and self.settings["admincount_is_privileged"])

    def broad_principal_name(self, sid: str) -> str | None:
        if sid in BROAD_SIDS:
            return BROAD_SIDS[sid]
        if self.domain_sid and sid.startswith(self.domain_sid + "-"):
            return BROAD_DOMAIN_RIDS.get(sid_rid(sid) or -1)
        return None


DEFAULT_THRESHOLDS: dict[str, Any] = {
    "inactive_days": 90,
    "privileged_inactive_days": 45,
    "service_password_max_age_days": 365,
    "krbtgt_max_age_days": 180,
    "admin_password_max_age_days": 365,
    "min_password_length": 12,
    "dc_patch_max_age_days": 60,
    "domain_admins_max_members": 5,
    "admincount_is_privileged": False,
    "computer_password_max_age_days": 90,
    "builtin_admin_recent_days": 35,
    "smartcard_password_max_age_days": 365,
    "backup_max_age_days": 7,
}


class Check:
    """Base class. Subclasses define metadata as class attributes and implement ``evaluate``."""

    id: ClassVar[str]
    title: ClassVar[str]
    category: ClassVar[str]
    severity: ClassVar[Severity]
    description: ClassVar[str]
    technical_details: ClassVar[str] = ""
    risk: ClassVar[str] = ""
    business_risk: ClassVar[str] = ""
    detection: ClassVar[str] = ""  # detection conditions in plain words
    recommendation: ClassVar[str] = ""
    references: ClassVar[list[dict[str, str]]] = []
    requires: ClassVar[tuple[str, ...]] = ()
    collection_commands: ClassVar[list[str]] = []
    prerequisites: ClassVar[list[str]] = []
    regression_risk: ClassVar[str] = ""
    validation_procedure: ClassVar[str] = ""
    implemented: ClassVar[bool] = True

    def evaluate(self, ctx: AnalysisContext) -> CheckOutcome:  # pragma: no cover - abstract
        raise NotImplementedError

    def remediation(self, obj: ObjectFinding, ctx: AnalysisContext) -> RemediationStep | None:
        return None

    @classmethod
    def metadata(cls) -> dict[str, Any]:
        return {
            "id": cls.id, "title": cls.title, "category": cls.category,
            "category_label": CATEGORIES.get(cls.category, cls.category), "severity": cls.severity,
            "description": cls.description, "technical_details": cls.technical_details, "risk": cls.risk,
            "business_risk": cls.business_risk, "detection": cls.detection,
            "recommendation": cls.recommendation, "references": cls.references,
            "requires": list(cls.requires), "collection_commands": cls.collection_commands,
            "prerequisites": cls.prerequisites, "regression_risk": cls.regression_risk,
            "validation_procedure": cls.validation_procedure, "implemented": cls.implemented,
        }


class NotImplementedCheck(Check):
    """Declared in the catalogue but not implemented yet: always reported as such."""

    implemented = False

    def evaluate(self, ctx: AnalysisContext) -> CheckOutcome:
        return CheckOutcome("not_implemented", message="Contrôle non implémenté dans cette version.")
