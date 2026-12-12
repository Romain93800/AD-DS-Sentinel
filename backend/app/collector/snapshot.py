"""Snapshot schema: the contract between the PowerShell collector and the analysis engine.

The collector (``collector/Invoke-ADSentinelCollector.ps1``) produces this structure as JSON.
All fields that depend on a collection step are optional: missing data must lead to the
``not_evaluated`` status in checks, never to a finding.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

SCHEMA_MAJOR = 1


class _M(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)


class ModuleStatus(_M):
    status: Literal["ok", "partial", "failed", "skipped"]
    duration_ms: int | None = None
    error: str | None = None
    warnings: list[str] = Field(default_factory=list)
    commands: list[str] = Field(default_factory=list)
    count: int | None = None


class CollectorInfo(_M):
    name: str = "AD Sentinel Collector"
    version: str
    host: str | None = None
    run_as: str | None = None
    ps_version: str | None = None
    server: str | None = None
    started_at: datetime
    finished_at: datetime | None = None


class PartitionBackup(_M):
    partition: str
    last_backup: datetime | None = None   # originating time of dSASignature (None = never backed up, if read)
    read: bool = True


class NamedObject(_M):
    name: str
    dn: str


class DisplaySpecifierCommand(_M):
    dn: str
    attribute: str   # adminContextMenu | shellContextMenu
    value: str       # "<order>,<menu text>,<command>"


class Domain(_M):
    dns_root: str
    netbios_name: str | None = None
    distinguished_name: str
    sid: str
    forest: str | None = None
    domain_mode: str | None = None
    forest_mode: str | None = None
    pdc_emulator: str | None = None
    configuration_dn: str | None = None
    machine_account_quota: int | None = None
    ds_heuristics: str | None = None
    recycle_bin_enabled: bool | None = None
    tombstone_lifetime: int | None = None
    laps_legacy_schema: bool | None = None
    laps_windows_schema: bool | None = None
    java_schema: bool | None = None   # RFC 2713 javaClassName attribute present in the schema
    smartcard_pwd_rotation: bool | None = None   # msDS-ExpirePasswordsOnSmartCardOnlyAccounts
    backups: list[PartitionBackup] = Field(default_factory=list)
    migration_groups: list[NamedObject] = Field(default_factory=list)     # groups named *$$$ (sIDHistory migration)
    display_specifier_commands: list[DisplaySpecifierCommand] = Field(default_factory=list)
    sysvol_replication: str | None = None  # DFSR | FRS | None (unknown)
    dfsr_migration_state: int | None = None


class PasswordPolicy(_M):
    min_length: int | None = None
    complexity_enabled: bool | None = None
    reversible_encryption: bool | None = None
    lockout_threshold: int | None = None
    lockout_duration_minutes: float | None = None
    lockout_observation_minutes: float | None = None
    max_age_days: float | None = None
    min_age_days: float | None = None
    history_count: int | None = None


class FineGrainedPolicy(PasswordPolicy):
    name: str
    dn: str | None = None
    precedence: int | None = None
    applies_to: list[str] = Field(default_factory=list)


class HostRegistry(_M):
    LDAPServerIntegrity: int | None = None
    LdapEnforceChannelBinding: int | None = None
    LmCompatibilityLevel: int | None = None
    NoLMHash: int | None = None
    RestrictNTLMInDomain: int | None = None
    # Anonymous access (Lsa / LanmanServer) - absent = OS default
    RestrictAnonymous: int | None = None          # default 0
    RestrictAnonymousSAM: int | None = None       # default 1
    EveryoneIncludesAnonymous: int | None = None  # default 0
    RestrictNullSessAccess: int | None = None     # default 1 (LanmanServer\Parameters)
    # Netlogon\Parameters
    RefusePasswordChange: int | None = None       # default 0


class HostSmb(_M):
    enable_smb1: bool | None = None
    require_signing: bool | None = None


class HostService(_M):
    status: str | None = None
    start_type: str | None = None


class HostHotfix(_M):
    id: str | None = None
    installed_on: datetime | None = None


class DcHost(_M):
    reachable: bool = False
    error: str | None = None
    registry_ok: bool = False  # True when the registry was read: a None value then means "absent" (OS default)
    registry: HostRegistry = Field(default_factory=HostRegistry)
    smb: HostSmb = Field(default_factory=HostSmb)
    spooler: HostService | None = None
    webclient: HostService | None = None  # status 'Absent' when the service is not installed
    last_hotfix: HostHotfix | None = None
    ldap_unsigned_binds_24h: int | None = None
    ldap_simple_binds_no_ssl_24h: int | None = None


class RodcInfo(_M):
    reveal_on_demand: list[str] = Field(default_factory=list)  # msDS-RevealOnDemandGroup (DNs)
    never_reveal: list[str] = Field(default_factory=list)      # msDS-NeverRevealGroup (DNs)
    revealed_users: list[str] = Field(default_factory=list)    # msDS-RevealedUsers (DNs of accounts cached on the RODC)
    krbtgt_link: str | None = None                             # msDS-KrbTgtLink
    managed_by: str | None = None


class DomainController(_M):
    name: str
    hostname: str
    computer_dn: str | None = None
    site: str | None = None
    os: str | None = None
    os_version: str | None = None
    ipv4: str | None = None
    is_global_catalog: bool | None = None
    is_read_only: bool | None = None
    fsmo_roles: list[str] = Field(default_factory=list)
    host: DcHost | None = None
    rodc: RodcInfo | None = None


class User(_M):
    sam: str
    dn: str
    sid: str
    enabled: bool
    uac: int
    display_name: str | None = None
    last_logon: datetime | None = None
    pwd_last_set: datetime | None = None
    when_created: datetime | None = None
    spns: list[str] = Field(default_factory=list)
    admin_count: int | None = None
    supported_enc_types: int | None = None
    allowed_to_delegate_to: list[str] = Field(default_factory=list)
    rbcd_principals: list[str] = Field(default_factory=list)
    member_of: list[str] = Field(default_factory=list)
    primary_group_id: int | None = None
    sid_history: list[str] = Field(default_factory=list)
    sensitive_attributes: list[str] = Field(default_factory=list)  # attribute NAMES only, never values
    upn: str | None = None
    mail: str | None = None
    script_path: str | None = None


class Computer(_M):
    name: str
    sam: str | None = None
    dn: str
    sid: str
    enabled: bool
    uac: int
    dns_hostname: str | None = None
    os: str | None = None
    os_version: str | None = None
    last_logon: datetime | None = None
    pwd_last_set: datetime | None = None
    spns: list[str] = Field(default_factory=list)
    allowed_to_delegate_to: list[str] = Field(default_factory=list)
    rbcd_principals: list[str] = Field(default_factory=list)
    primary_group_id: int | None = None
    laps_legacy: bool | None = None
    laps_windows: bool | None = None
    creator_sid: str | None = None   # mS-DS-CreatorSID: set when a user joined the computer (MachineAccountQuota)
    owner_sid: str | None = None     # owner of the computer object, collected when creator_sid is set


class ServiceAccount(_M):
    name: str
    dn: str
    sid: str
    kind: Literal["gmsa", "msa", "dmsa"] = "gmsa"
    enabled: bool = True
    uac: int | None = None
    allowed_to_delegate_to: list[str] = Field(default_factory=list)
    password_readers: list[str] = Field(default_factory=list)  # SIDs allowed to retrieve gMSA password


class Member(_M):
    dn: str
    sid: str | None = None
    name: str | None = None
    object_class: str | None = None
    enabled: bool | None = None
    path: list[str] = Field(default_factory=list)  # nested group DNs between the group and the member


class PrivilegedGroup(_M):
    key: str
    name: str
    dn: str
    sid: str
    direct_members: list[Member] = Field(default_factory=list)
    effective_members: list[Member] = Field(default_factory=list)


class Trust(_M):
    name: str
    target: str | None = None
    direction: str | None = None
    trust_type: str | None = None
    forest_transitive: bool | None = None
    intra_forest: bool | None = None
    sid_filtering_quarantined: bool | None = None
    sid_filtering_forest_aware: bool | None = None
    selective_authentication: bool | None = None
    tgt_delegation: bool | None = None
    uses_aes_keys: bool | None = None
    trust_attributes: int | None = None
    supported_enc_types: int | None = None  # msDS-SupportedEncryptionTypes of the trusted domain object
    when_changed: datetime | None = None     # TDO whenChanged: the trust password rotates every 30 days


class GpLink(_M):
    target_dn: str
    enabled: bool = True
    enforced: bool = False


class OuLink(_M):
    gpo_id: str
    enabled: bool = True
    enforced: bool = False


class OrganizationalUnit(_M):
    name: str
    dn: str
    block_inheritance: bool = False
    links: list[OuLink] = Field(default_factory=list)


class GpoPermission(_M):
    trustee: str | None = None
    trustee_sid: str | None = None
    trustee_type: str | None = None
    permission: str
    inherited: bool | None = None
    denied: bool | None = None


class Gpo(_M):
    id: str
    name: str
    dn: str | None = None
    status: str | None = None  # AllSettingsEnabled | UserSettingsDisabled | ComputerSettingsDisabled | AllSettingsDisabled
    created: datetime | None = None
    modified: datetime | None = None
    links: list[GpLink] = Field(default_factory=list)
    permissions: list[GpoPermission] = Field(default_factory=list)


class GpoSettingsFiles(_M):
    """Raw policy files of one GPO read from SYSVOL (base64). Parsed by app.engine.gpo_parse."""
    gpo_id: str
    gpttmpl: str | None = None               # Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf
    machine_registry_pol: str | None = None  # Machine\Registry.pol
    machine_scripts: str | None = None       # Machine\Scripts\scripts.ini (startup/shutdown)
    machine_psscripts: str | None = None     # Machine\Scripts\psscripts.ini
    user_scripts: str | None = None          # User\Scripts\scripts.ini (logon/logoff)
    user_psscripts: str | None = None        # User\Scripts\psscripts.ini
    machine_audit_csv: str | None = None     # Machine\Microsoft\Windows NT\Audit\audit.csv (advanced audit policy)
    machine_files: str | None = None         # Machine\Preferences\Files\Files.xml
    user_files: str | None = None            # User\Preferences\Files\Files.xml


class GppPassword(_M):
    gpo_id: str | None = None
    file: str
    element: str | None = None
    account_name: str | None = None
    changed: str | None = None


class Ace(_M):
    trustee_sid: str
    trustee: str | None = None
    rights: str
    type: Literal["Allow", "Deny"] = "Allow"
    object_type: str | None = None  # GUID (lower-case)
    inherited_object_type: str | None = None
    is_inherited: bool = False
    inheritance_type: str | None = None


class ObjectAcl(_M):
    object_dn: str
    object_name: str | None = None
    object_type: str  # domain | adminsdholder | group | ou | gpo | user | computer | container
    owner_sid: str | None = None
    owner: str | None = None
    aces: list[Ace] = Field(default_factory=list)


class CaCertificate(_M):
    subject: str | None = None
    thumbprint: str | None = None
    signature_algorithm: str | None = None   # friendly name, e.g. sha256RSA
    signature_oid: str | None = None
    key_algorithm: str | None = None         # e.g. RSA, ECC
    key_size: int | None = None
    key_exponent: int | None = None          # RSA public exponent
    not_after: datetime | None = None


class CertificateAuthority(_M):
    """Enterprise CA (pKIEnrollmentService object)."""
    name: str
    dn: str
    dns_hostname: str | None = None
    templates: list[str] = Field(default_factory=list)   # published template names (certificateTemplates)
    certificates: list[CaCertificate] = Field(default_factory=list)


class CertStore(_M):
    """Certificates published forest-wide: root (CN=Certification Authorities), aia, ntauth."""
    kind: Literal["root", "aia", "ntauth"]
    name: str
    dn: str
    certificates: list[CaCertificate] = Field(default_factory=list)


class CertTemplate(_M):
    name: str
    display_name: str | None = None
    dn: str
    schema_version: int | None = None
    name_flag: int | None = None          # msPKI-Certificate-Name-Flag
    enrollment_flag: int | None = None    # msPKI-Enrollment-Flag
    ra_signature: int | None = None       # msPKI-RA-Signature (authorized signatures required)
    ekus: list[str] = Field(default_factory=list)                  # pKIExtendedKeyUsage
    application_policies: list[str] = Field(default_factory=list)  # msPKI-Certificate-Application-Policy
    published_by: list[str] = Field(default_factory=list)          # CA names publishing the template
    acl: ObjectAcl | None = None


class FileAce(_M):
    trustee_sid: str
    trustee: str | None = None
    rights: str
    mask: int | None = None
    type: str = "Allow"
    is_inherited: bool = False


class FileAcl(_M):
    """NTFS ACL (write-capable ACEs only) of a script or file executed / deployed by GPO or scriptPath."""
    path: str
    kind: Literal["script", "file"]
    source: str            # gpo:<id> | user:<sam>
    exists: bool = True
    owner_sid: str | None = None
    aces: list[FileAce] = Field(default_factory=list)


class Site(_M):
    name: str
    dn: str | None = None
    subnets: list[str] = Field(default_factory=list)


class Subnet(_M):
    name: str
    site: str | None = None


class ReplicationFailure(_M):
    server: str
    partner: str | None = None
    failure_count: int | None = None
    first_failure: datetime | None = None
    last_error: int | None = None


class DnsZone(_M):
    server: str
    name: str
    dynamic_update: str | None = None  # None | NonsecureAndSecure | Secure
    is_ds_integrated: bool | None = None
    zone_type: str | None = None
    is_reverse: bool | None = None
    secure_secondaries: str | None = None  # NoTransfer | TransferAnyServer | TransferToZoneNameServer | TransferToSecureServers


class Snapshot(_M):
    schema_version: str
    collector: CollectorInfo
    collection: dict[str, ModuleStatus] = Field(default_factory=dict)
    domain: Domain | None = None
    password_policy: PasswordPolicy | None = None
    fine_grained_policies: list[FineGrainedPolicy] = Field(default_factory=list)
    domain_controllers: list[DomainController] = Field(default_factory=list)
    users: list[User] = Field(default_factory=list)
    computers: list[Computer] = Field(default_factory=list)
    service_accounts: list[ServiceAccount] = Field(default_factory=list)
    privileged_groups: list[PrivilegedGroup] = Field(default_factory=list)
    trusts: list[Trust] = Field(default_factory=list)
    ous: list[OrganizationalUnit] = Field(default_factory=list)
    gpos: list[Gpo] = Field(default_factory=list)
    gpo_settings: list[GpoSettingsFiles] = Field(default_factory=list)
    gpp_passwords: list[GppPassword] = Field(default_factory=list)
    acls: list[ObjectAcl] = Field(default_factory=list)
    cert_authorities: list[CertificateAuthority] = Field(default_factory=list)
    cert_templates: list[CertTemplate] = Field(default_factory=list)
    cert_stores: list[CertStore] = Field(default_factory=list)
    dns_zone_acls: list[ObjectAcl] = Field(default_factory=list)
    deployed_file_acls: list[FileAcl] = Field(default_factory=list)
    sites: list[Site] = Field(default_factory=list)
    subnets: list[Subnet] = Field(default_factory=list)
    replication_failures: list[ReplicationFailure] = Field(default_factory=list)
    dns_zones: list[DnsZone] = Field(default_factory=list)

    def module_ok(self, name: str) -> bool:
        st = self.collection.get(name)
        return st is not None and st.status in ("ok", "partial")

    def summary(self) -> dict[str, Any]:
        return {
            "users": len(self.users),
            "users_enabled": sum(1 for u in self.users if u.enabled),
            "computers": len(self.computers),
            "computers_enabled": sum(1 for c in self.computers if c.enabled),
            "domain_controllers": len(self.domain_controllers),
            "gpos": len(self.gpos),
            "ous": len(self.ous),
            "trusts": len(self.trusts),
            "service_accounts": len(self.service_accounts),
            "sites": len(self.sites),
            "subnets": len(self.subnets),
            "privileged_groups": len(self.privileged_groups),
            "cert_authorities": len(self.cert_authorities),
            "cert_templates": len(self.cert_templates),
        }
