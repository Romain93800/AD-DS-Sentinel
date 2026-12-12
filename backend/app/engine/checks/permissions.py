"""E. Permissions Active Directory (ACL des objets sensibles)."""
from __future__ import annotations

from ...collector.snapshot import Ace, ObjectAcl
from ...powershell.literals import q
from ...powershell.templates import wrap
from ..base import AnalysisContext, Check, CheckOutcome, NotImplementedCheck, ObjectFinding, RemediationStep, sid_rid
from ..registry import register
from ._common import REF, manual_step

EMPTY_GUID = "00000000-0000-0000-0000-000000000000"
G = {
    "member": "bf9679c0-0de6-11d0-a285-00aa003049e2",  # attribute AND Self-Membership validated write
    "membership_set": "bc0ac240-79a9-11d0-9020-00c04fc2d4cf",
    "spn": "f3a64788-5306-11d1-a9c5-0000f80367c1",
    "key_credential_link": "5b47d60f-6090-40b2-9f37-2a4de88f3063",
    "rbcd": "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79",
    "gplink": "f30e3bbe-9ff0-11d1-b603-0000f80367c1",
    "script_path": "bf9679a8-0de6-11d0-a285-00aa003049e2",
    "uac": "bf967a68-0de6-11d0-a285-00aa003049e2",
    "account_restrictions_set": "4c164200-20c0-11d0-a768-00aa003049e2",
    "gpc_file_sys_path": "f30e3bc1-9ff0-11d1-b603-0000f80367c1",
    "force_change_password": "00299570-246d-11d0-a768-00aa006e0529",
    "get_changes": "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
    "get_changes_all": "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
    "get_changes_filtered": "89e95b76-444d-4c62-991a-0facbeda640c",
}
NAMES = {v: k for k, v in G.items()}
DANGEROUS_PROPS = {
    "user": {G["spn"], G["key_credential_link"], G["script_path"], G["uac"], G["account_restrictions_set"]},
    "computer": {G["key_credential_link"], G["rbcd"], G["uac"], G["account_restrictions_set"]},
    "group": {G["member"], G["membership_set"]},
    "ou": {G["gplink"]},
    "domain": {G["gplink"]},
    "gpo": {G["gpc_file_sys_path"]},
}
DANGEROUS_PROPS["adminsdholder"] = set().union(*DANGEROUS_PROPS.values())
ACL_CMD = ("(New-Object DirectoryServices.DirectoryEntry 'LDAP://<DN>').ObjectSecurity.GetAccessRules($true,$true,"
           "[Security.Principal.SecurityIdentifier])")
DCSYNC_RIGHTS = {G["get_changes_all"], G["get_changes_filtered"]}


def _ot(ace: Ace) -> str | None:
    v = (ace.object_type or "").lower()
    return None if not v or v == EMPTY_GUID else v


def dangerous_reason(ace: Ace, kind: str) -> str | None:
    """Why this ACE gives control over an object of type ``kind`` (None if harmless)."""
    if ace.type != "Allow":
        return None
    rights = {r.strip() for r in ace.rights.split(",")}
    ot = _ot(ace)
    if "GenericAll" in rights:
        return "GenericAll"
    if "WriteDacl" in rights:
        return "WriteDacl"
    if "WriteOwner" in rights:
        return "WriteOwner"
    if "GenericWrite" in rights:
        return "GenericWrite"
    if "WriteProperty" in rights:
        if ot is None:
            return "WriteProperty (tous les attributs)"
        if ot in DANGEROUS_PROPS.get(kind, set()):
            return f"WriteProperty ({NAMES.get(ot, ot)})"
    if "ExtendedRight" in rights:
        if ot is None and kind != "domain":  # on the domain head, handled by ADS-ACL-002 (DCSync)
            return "ExtendedRight (tous les droits étendus)"
        if ot == G["force_change_password"] and kind in ("user", "computer", "adminsdholder"):
            return "ExtendedRight (User-Force-Change-Password)"
    if "Self" in rights and kind in ("group", "adminsdholder") and ot in (None, G["member"]):
        return "Self (Self-Membership)"
    return None


def applies_to_object(ace: Ace) -> bool:
    return (ace.inheritance_type or "None") not in ("Descendents", "Children")


def ace_obj(acl: ObjectAcl, ace: Ace, reason: str, ctx: AnalysisContext, **extra) -> ObjectFinding:
    return ObjectFinding(
        name=acl.object_name or acl.object_dn.split(",")[0], object_type=acl.object_type,
        distinguished_name=acl.object_dn, sid=ace.trustee_sid,
        attribute=f"ACE {ace.trustee or ace.trustee_sid}", current_value=f"{ace.rights} ({reason})",
        recommended_value="ACE supprimée",
        details={"trustee": ace.trustee, "trustee_sid": ace.trustee_sid, "rights": ace.rights, "reason": reason,
                 "object_type_guid": ace.object_type, "object_type_name": NAMES.get(_ot(ace) or "", None),
                 "inherited_object_type": ace.inherited_object_type, "is_inherited": ace.is_inherited,
                 "inheritance_type": ace.inheritance_type,
                 "broad_principal": ctx.broad_principal_name(ace.trustee_sid) is not None, **extra})


def scan_acls(ctx: AnalysisContext, kinds: tuple[str, ...], only_privileged_targets: bool = False,
              include_child_aces: bool = False) -> list[ObjectFinding]:
    objs = []
    for acl in ctx.snapshot.acls:
        if acl.object_type not in kinds:
            continue
        if only_privileged_targets and acl.object_type in ("user", "computer"):
            if not (acl.object_dn.lower() in ctx.tier0_member_paths or acl.object_dn.lower() in ctx.dc_computer_dns):
                continue
        for ace in acl.aces:
            if ace.trustee_sid in ctx.privileged_sids:
                continue
            on_children = not applies_to_object(ace)
            if on_children and not include_child_aces:
                continue
            reason = dangerous_reason(ace, acl.object_type)
            if reason:
                objs.append(ace_obj(acl, ace, reason + (" — sur les objets enfants" if on_children else ""), ctx))
    return objs


def remove_ace_step(check_id: str, obj: ObjectFinding) -> RemediationStep:
    d = obj.details
    if d.get("is_inherited"):
        body = f"""
# Cette ACE est HÉRITÉE : elle doit être supprimée sur l'objet parent qui la définit.
$Identity = {q(obj.distinguished_name or '', 'dn')}
(Get-Acl -Path ('AD:\\' + $Identity)).Access | Where-Object {{ $_.IsInherited }} |
    Select-Object IdentityReference, ActiveDirectoryRights, ObjectType, InheritanceType
# Remonter l'arborescence (dsacls <DN parent>) pour localiser l'ACE explicite correspondante.
"""
        return manual_step(check_id, f"Localiser l'ACE héritée de {d.get('trustee') or d.get('trustee_sid')}",
                           obj.distinguished_name or obj.name, body, risk="medium",
                           prerequisites=["Analyser l'objet parent : la suppression y affectera tous ses descendants."],
                           explanation=[{"command": "Get-Acl AD:\\<DN>", "explanation": "Liste les ACE héritées pour identifier leur origine."}])
    dn = q(obj.distinguished_name or "", "dn")
    sid = q(d["trustee_sid"], "sid")
    rights = q(d["rights"], "rights")
    otype = q((d.get("object_type_guid") or EMPTY_GUID).lower(), "guid")
    open_de = (
        "$Path = 'LDAP://' + $Server + '/' + ($Identity -replace '/', '\\/')\n"
        "$DE = New-Object System.DirectoryServices.DirectoryEntry($Path)\n"
        "$DE.Options.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl\n"
        "$DE.RefreshCache(@('nTSecurityDescriptor'))"
    )
    match = ("$Match = { param($r) ($r.IdentityReference.Value -eq $TrusteeSid) -and (-not $r.IsInherited) -and "
             "($r.AccessControlType.ToString() -eq 'Allow') -and ($r.ActiveDirectoryRights.ToString() -eq $Rights) -and "
             "($r.ObjectType.ToString() -eq $ObjectType) }")
    find = "@($DE.ObjectSecurity.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]) | Where-Object { & $Match $_ })"
    sddl = "$DE.ObjectSecurity.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)"
    head = f"""
$Identity = {dn}
$TrusteeSid = {sid}
$Rights = {rights}
$ObjectType = {otype}
{open_de}
{match}
"""
    body = head + f"""
$ADS.before = {sddl}
$Rules = {find}
if ($Rules.Count -eq 0) {{ throw 'ACE introuvable : déjà corrigée ou modifiée depuis l''audit.' }}
$SD = $DE.ObjectSecurity
foreach ($Rule in $Rules) {{ $SD.RemoveAccessRuleSpecific($Rule) }}
$DE.ObjectSecurity = $SD
$DE.CommitChanges()
$DE.RefreshCache(@('nTSecurityDescriptor'))
$ADS.after = {sddl}
$ADS.compliant = ({find}.Count -eq 0)
"""
    rollback = f"""
$Identity = {dn}
{open_de}
if (-not $Before.before) {{ throw 'Aucun SDDL sauvegardé : retour arrière impossible.' }}
$SD = $DE.ObjectSecurity
$SD.SetSecurityDescriptorSddlForm([string]$Before.before, [System.Security.AccessControl.AccessControlSections]::Access)
$DE.ObjectSecurity = $SD
$DE.CommitChanges()
$DE.RefreshCache(@('nTSecurityDescriptor'))
$ADS.after = {sddl}
$ADS.compliant = ($ADS.after -eq [string]$Before.before)
"""
    verify = head + f"""
$ADS.after = {find}.Count
$ADS.compliant = ($ADS.after -eq 0)
"""
    target = obj.distinguished_name or obj.name
    title = f"Supprimer l'ACE {d['rights']} de {d.get('trustee') or d['trustee_sid']} sur {obj.name}"
    prereq = ["Vérifier que ce droit ne correspond pas à une délégation documentée (outil de provisionnement, Exchange, Entra Connect...).",
              "La DACL complète (SDDL) est sauvegardée avant modification pour permettre le retour arrière."]
    if obj.object_type in ("group", "user") :
        prereq.append("Objet protégé (adminCount=1) : si l'ACE existe aussi sur AdminSDHolder, la corriger d'abord là-bas, "
                      "sinon SDProp la réappliquera dans l'heure.")
    return RemediationStep(
        title=title, risk="medium",
        script=wrap("remediation", check_id, title, target, body),
        rollback_script=wrap("rollback", check_id, "Rollback: " + title, target, rollback, needs_before_state=True),
        verification_script=wrap("verification", check_id, "Verify: " + title, target, verify),
        prerequisites=prereq,
        explanation=[
            {"command": "DirectoryEntry + SecurityMasks = Dacl", "explanation": "Ouvre l'objet sur le PDC en ne manipulant que la DACL (propriétaire et SACL inchangés)."},
            {"command": "GetAccessRules($true, $false, SecurityIdentifier)", "explanation": "Liste les seules ACE explicites, identifiées par SID (indépendant de la langue)."},
            {"command": "RemoveAccessRuleSpecific", "explanation": "Supprime exactement l'ACE détectée (même SID, mêmes droits, même type d'objet) ; le script échoue si elle n'existe plus."},
            {"command": "CommitChanges", "explanation": "Écrit la DACL ; elle est relue pour vérifier la disparition de l'ACE."},
        ],
        changes=[{"object": target, "attribute": "nTSecurityDescriptor (DACL)",
                  "before": f"{d.get('trustee') or d['trustee_sid']}: {d['rights']}", "after": "(ACE supprimée)"}])


class _AclCheck(Check):
    category = "permissions"
    requires = ("acls", "privileged_groups")
    collection_commands = [ACL_CMD]
    references = [REF["adminsdholder"]]
    regression_risk = "Moyen : une délégation légitime mais non documentée peut cesser de fonctionner."
    validation_procedure = "Relire la DACL de l'objet : l'ACE ne doit plus être présente."
    kinds: tuple[str, ...] = ()
    privileged_only = False
    child_aces = False

    def evaluate(self, ctx):
        if not any(a.object_type in self.kinds for a in ctx.snapshot.acls):
            return CheckOutcome("not_evaluated", message="Aucune ACL de ce type d'objet dans le snapshot.")
        objs = scan_acls(ctx, self.kinds, self.privileged_only, self.child_aces)
        sev = "critical" if any(o.details["broad_principal"] for o in objs) and self.severity == "high" else None
        return CheckOutcome("fail" if objs else "pass", objs, severity_override=sev)

    def remediation(self, obj, ctx):
        return remove_ace_step(self.id, obj)


@register
class DomainRootAcl(_AclCheck):
    id = "ADS-ACL-001"
    title = "Permissions dangereuses sur la racine du domaine"
    severity = "critical"
    kinds = ("domain",)
    description = "Un principal non privilégié détient GenericAll, GenericWrite, WriteDacl, WriteOwner ou une écriture sensible sur l'objet domaine."
    technical_details = "Le contrôle de l'objet domaine permet de s'octroyer DCSync, de modifier gPLink ou ms-DS-MachineAccountQuota."
    risk = "Compromission complète du domaine."
    business_risk = "Perte totale de contrôle de l'annuaire."
    detection = "ACE Allow, non héritée ou héritée, s'appliquant à l'objet domaine, octroyant un droit de contrôle à un SID hors Tier 0."
    recommendation = "Supprimer l'ACE ou la restreindre au strict besoin (délégation documentée)."

    def evaluate(self, ctx):
        out = super().evaluate(ctx)
        for o in out.objects:
            if "exchange" in (o.details.get("trustee") or "").lower():
                # Exchange Windows Permissions / Exchange Trusted Subsystem with WriteDacl on the domain head (pre-2019 setups)
                o.details["exchange_candidate"] = True
        if any(o.details.get("exchange_candidate") for o in out.objects):
            out.message = ((out.message + " ; ") if out.message else "") + \
                "Droits Exchange sur la racine du domaine : appliquer les correctifs Exchange (mode split permissions / mises à jour de 2019) avant de retirer l'ACE."
        return out


@register
class DcSyncRights(Check):
    id = "ADS-ACL-002"
    title = "Droits de réplication (DCSync) accordés à des comptes non privilégiés"
    category = "permissions"
    severity = "critical"
    description = "Un principal non privilégié détient « Replicating Directory Changes All » sur le domaine."
    technical_details = ("Les droits DS-Replication-Get-Changes(-All) permettent d'extraire tous les secrets du domaine (hash NT, clés krbtgt) "
                         "via le protocole de réplication (DCSync), sans accès au contrôleur.")
    risk = "Extraction de tous les mots de passe du domaine."
    business_risk = "Compromission totale et persistante (Golden Ticket)."
    detection = "ACE Allow sur la tête de domaine : ExtendedRight sur 1131f6ad (Get-Changes-All) ou 89e95b76, ExtendedRight sans type, ou GenericAll ; SID hors Tier 0."
    recommendation = "Supprimer ces droits. Exception légitime : le compte de synchronisation Entra Connect (MSOL_*), qui doit alors être protégé comme un compte Tier 0."
    references = [REF["dcsync"]]
    requires = ("acls", "privileged_groups")
    collection_commands = [ACL_CMD]
    regression_risk = "Élevé si le principal est un outil de synchronisation d'identité légitime."
    validation_procedure = "Plus aucun principal non Tier 0 ne détient Get-Changes-All sur le domaine."

    def evaluate(self, ctx):
        acls = [a for a in ctx.snapshot.acls if a.object_type == "domain"]
        if not acls:
            return CheckOutcome("not_evaluated", message="ACL de la tête de domaine non collectée.")
        objs = []
        for acl in acls:
            for ace in acl.aces:
                if ace.type != "Allow" or ace.trustee_sid in ctx.privileged_sids or not applies_to_object(ace):
                    continue
                rights = {r.strip() for r in ace.rights.split(",")}
                ot = _ot(ace)
                if "GenericAll" in rights or ("ExtendedRight" in rights and (ot is None or ot in DCSYNC_RIGHTS)):
                    name = ace.trustee or ""
                    sync = name.split("\\")[-1].upper().startswith(("MSOL_", "SYNC_", "AAD_"))
                    objs.append(ace_obj(acl, ace, "DCSync", ctx, entra_connect_candidate=sync))
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        step = remove_ace_step(self.id, obj)
        if obj.details.get("entra_connect_candidate"):
            step.prerequisites.insert(0, "Le nom suggère un compte de synchronisation Entra Connect : NE PAS supprimer si la synchronisation "
                                         "des hachages de mots de passe est utilisée ; protéger plutôt ce compte et son serveur comme Tier 0.")
            step.risk = "high"
        return step


@register
class AdminSdHolderAcl(_AclCheck):
    id = "ADS-ACL-003"
    title = "Permissions dangereuses sur AdminSDHolder"
    severity = "critical"
    kinds = ("adminsdholder",)
    description = "AdminSDHolder accorde un droit de contrôle à un principal non privilégié."
    technical_details = "SDProp recopie toutes les 60 minutes la DACL d'AdminSDHolder sur tous les comptes et groupes protégés (adminCount=1) : c'est un mécanisme de persistance classique."
    risk = "Contrôle permanent de tous les comptes et groupes privilégiés."
    business_risk = "Compromission persistante du domaine."
    detection = "ACE Allow de contrôle sur CN=AdminSDHolder,CN=System pour un SID hors Tier 0."
    recommendation = "Supprimer l'ACE sur AdminSDHolder puis vérifier les objets protégés après le prochain passage de SDProp."


@register
class PrivilegedGroupAcl(_AclCheck):
    id = "ADS-ACL-004"
    title = "Permissions dangereuses sur les groupes privilégiés"
    severity = "critical"
    kinds = ("group",)
    description = "Un principal non privilégié peut modifier un groupe Tier 0 (ajout de membres, changement de DACL)."
    technical_details = "WriteProperty sur member, Self-Membership, GenericAll/GenericWrite/WriteDacl/WriteOwner sur Domain Admins, Administrators, etc."
    risk = "Ajout de l'attaquant dans un groupe d'administration."
    business_risk = "Compromission complète du domaine."
    detection = "ACE Allow de contrôle sur un groupe privilégié pour un SID hors Tier 0."
    recommendation = "Supprimer l'ACE (sur AdminSDHolder si elle y figure aussi)."


@register
class OuAcl(_AclCheck):
    id = "ADS-ACL-005"
    title = "Permissions dangereuses sur des unités d'organisation"
    severity = "high"
    kinds = ("ou",)
    child_aces = True
    description = "Un principal large ou non privilégié détient un droit de contrôle sur une OU ou sur ses objets enfants."
    technical_details = "Le contrôle d'une OU permet de lier une GPO (gPLink) ou de prendre la main sur tous les objets qu'elle contient. Les délégations légitimes doivent être revues et documentées."
    risk = "Prise de contrôle des comptes et ordinateurs de l'OU ; compromission du domaine si l'OU contient des objets Tier 0."
    business_risk = "Élévation de privilèges et mouvement latéral."
    detection = "ACE Allow de contrôle sur un objet OU (y compris ACE héritables vers les enfants) pour un SID hors Tier 0. CRITIQUE si le principal est large."
    recommendation = "Revoir chaque délégation : la supprimer ou la restreindre à un groupe dédié et aux seuls attributs nécessaires."


@register
class GpoObjectAcl(_AclCheck):
    id = "ADS-ACL-006"
    title = "Permissions dangereuses sur les objets GPO (annuaire)"
    severity = "high"
    kinds = ("gpo",)
    description = "Un principal non privilégié peut modifier l'objet groupPolicyContainer d'une GPO."
    technical_details = "Le contrôle du GPC (et de gPCFileSysPath) permet de rediriger la GPO vers un partage malveillant ou d'en modifier le contenu."
    risk = "Exécution de code sur les machines ciblées par la GPO."
    business_risk = "Compromission à grande échelle."
    detection = "ACE Allow de contrôle sur CN={GUID},CN=Policies,CN=System pour un SID hors Tier 0. Complète ADS-GPO-002/003 (vue GPMC)."
    recommendation = "Gérer les droits via Set-GPPermission (GPMC) ; supprimer les ACE directes non documentées."


@register
class PrivilegedObjectAcl(_AclCheck):
    id = "ADS-ACL-007"
    title = "Permissions dangereuses sur des comptes privilégiés ou des contrôleurs de domaine"
    severity = "critical"
    kinds = ("user", "computer")
    privileged_only = True
    description = "Un principal non privilégié détient un droit de contrôle sur un compte Tier 0 ou sur l'objet ordinateur d'un DC."
    technical_details = "Réinitialisation de mot de passe, écriture de msDS-KeyCredentialLink (Shadow Credentials), de SPN (Kerberoasting ciblé) ou RBCD sur un DC."
    risk = "Prise de contrôle d'un compte administrateur ou d'un contrôleur de domaine."
    business_risk = "Compromission complète du domaine."
    detection = "ACE Allow de contrôle pour un SID hors Tier 0 sur un utilisateur membre effectif d'un groupe Tier 0 ou un ordinateur DC."
    recommendation = "Supprimer l'ACE ; vérifier AdminSDHolder pour les comptes protégés."


@register
class SensitiveObjectOwner(Check):
    id = "ADS-ACL-008"
    title = "Objets sensibles appartenant à un principal non privilégié"
    category = "permissions"
    severity = "high"
    description = "Le propriétaire d'un objet sensible (domaine, AdminSDHolder, groupe privilégié, GPO, OU, compte Tier 0, DC) n'est pas Tier 0."
    technical_details = "Le propriétaire dispose implicitement de READ_CONTROL et WRITE_DAC : il peut s'octroyer n'importe quel droit sur l'objet."
    risk = "Prise de contrôle de l'objet par son propriétaire."
    business_risk = "Élévation de privilèges discrète."
    detection = "owner_sid de l'objet hors des SID Tier 0 (Domain Admins, Enterprise Admins, Administrators, SYSTEM...)."
    recommendation = "Réattribuer la propriété à Domain Admins."
    requires = ("acls", "privileged_groups")
    collection_commands = [ACL_CMD.replace("GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])", "GetOwner([Security.Principal.SecurityIdentifier])")]
    regression_risk = "Faible."
    validation_procedure = "Le propriétaire doit être un groupe Tier 0."

    def evaluate(self, ctx):
        objs = []
        for acl in ctx.snapshot.acls:
            if not acl.owner_sid or acl.owner_sid in ctx.privileged_sids:
                continue
            if acl.object_type in ("user", "computer") and not (
                    acl.object_dn.lower() in ctx.tier0_member_paths or acl.object_dn.lower() in ctx.dc_computer_dns):
                continue
            objs.append(ObjectFinding(name=acl.object_name or acl.object_dn.split(",")[0], object_type=acl.object_type,
                                      distinguished_name=acl.object_dn, sid=acl.owner_sid, attribute="owner",
                                      current_value=acl.owner or acl.owner_sid, recommended_value="Domain Admins",
                                      details={"owner_sid": acl.owner_sid}))
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        dn = q(obj.distinguished_name or "", "dn")
        da_sid = q(f"{ctx.domain_sid}-512", "sid")
        old = q(obj.details["owner_sid"], "sid")
        open_de = ("$Path = 'LDAP://' + $Server + '/' + ($Identity -replace '/', '\\/')\n"
                   "$DE = New-Object System.DirectoryServices.DirectoryEntry($Path)\n"
                   "$DE.Options.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Owner\n"
                   "$DE.RefreshCache(@('nTSecurityDescriptor'))")
        get = "$DE.ObjectSecurity.GetOwner([System.Security.Principal.SecurityIdentifier]).Value"
        def setter(sid_var):
            return (f"$SD = $DE.ObjectSecurity\n$SD.SetOwner([System.Security.Principal.SecurityIdentifier]{sid_var})\n"
                    "$DE.ObjectSecurity = $SD\n$DE.CommitChanges()\n$DE.RefreshCache(@('nTSecurityDescriptor'))")
        body = f"""
$Identity = {dn}
$NewOwner = {da_sid}
{open_de}
$ADS.before = {get}
{setter('$NewOwner')}
$ADS.after = {get}
$ADS.compliant = ($ADS.after -eq $NewOwner)
"""
        rollback = f"""
$Identity = {dn}
$OldOwner = {old}
{open_de}
{setter('$OldOwner')}
$ADS.after = {get}
$ADS.compliant = ($ADS.after -eq $OldOwner)
"""
        verify = f"""
$Identity = {dn}
$NewOwner = {da_sid}
{open_de}
$ADS.after = {get}
$ADS.compliant = ($ADS.after -eq $NewOwner)
"""
        target = obj.distinguished_name or obj.name
        title = f"Attribuer la propriété de {obj.name} à Domain Admins"
        return RemediationStep(
            title=title, risk="low",
            script=wrap("remediation", self.id, title, target, body),
            rollback_script=wrap("rollback", self.id, "Rollback: " + title, target, rollback),
            verification_script=wrap("verification", self.id, "Verify: " + title, target, verify),
            prerequisites=["Le compte exécutant doit disposer de WRITE_OWNER (ou SeTakeOwnershipPrivilege) sur l'objet."],
            explanation=[{"command": "SecurityMasks = Owner", "explanation": "Seul le propriétaire est lu/écrit ; la DACL est inchangée."},
                         {"command": "SetOwner(Domain Admins)", "explanation": "Remplace le propriétaire par le groupe Domain Admins du domaine."}],
            changes=[{"object": target, "attribute": "owner", "before": obj.current_value, "after": "Domain Admins"}])


@register
class IndirectPrivilegePaths(NotImplementedCheck):
    id = "ADS-ACL-009"
    title = "Chemins d'escalade de privilèges indirects (multi-sauts)"
    category = "permissions"
    severity = "high"
    description = ("Analyse de graphe (appartenances + ACE + sessions) pour trouver les chaînes de contrôle menant à Tier 0. "
                   "Les contrôles ADS-ACL-001 à 008 couvrent le contrôle direct (1 saut) des objets Tier 0.")


@register
class UnprotectedOus(Check):
    id = "ADS-ACL-011"
    title = "Unités d'organisation non protégées contre la suppression accidentelle"
    category = "permissions"
    severity = "low"
    description = "OU dépourvues de l'ACE de refus « Tout le monde : supprimer / supprimer l'arborescence » (case « Protéger contre la suppression accidentelle »)."
    technical_details = ("La protection ajoute sur l'OU une ACE Deny Everyone (Delete, DeleteTree). Sans elle, une erreur de manipulation ou un script "
                         "peut supprimer une OU et tous les comptes qu'elle contient en une seule opération.")
    risk = "Suppression massive d'objets (accidentelle ou malveillante) entraînant une indisponibilité."
    business_risk = "Arrêt de service, restauration lourde (surtout sans corbeille AD)."
    detection = "OU sans ACE explicite Deny pour S-1-1-0 portant Delete et DeleteTree."
    recommendation = "Activer « Protéger contre la suppression accidentelle » sur toutes les OU."
    references = [{"title": "Set-ADOrganizationalUnit -ProtectedFromAccidentalDeletion (Microsoft Learn)",
                   "url": "https://learn.microsoft.com/powershell/module/activedirectory/set-adorganizationalunit"}]
    requires = ("acls", "ous")
    collection_commands = [ACL_CMD]
    regression_risk = "Aucun : la suppression reste possible après avoir retiré la protection."
    validation_procedure = "ProtectedFromAccidentalDeletion = vrai sur l'OU."

    def evaluate(self, ctx):
        objs = []
        for acl in ctx.snapshot.acls:
            if acl.object_type != "ou":
                continue
            protected = any(a.type == "Deny" and a.trustee_sid == "S-1-1-0" and not a.is_inherited
                            and {"Delete", "DeleteTree"} <= {r.strip() for r in a.rights.split(",")} for a in acl.aces)
            if not protected:
                objs.append(ObjectFinding(name=acl.object_name or acl.object_dn.split(",")[0][3:], object_type="organizationalUnit",
                                          distinguished_name=acl.object_dn, attribute="ProtectedFromAccidentalDeletion",
                                          current_value=False, recommended_value=True))
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        dn = q(obj.distinguished_name or "", "dn")
        cap = "(Get-ADOrganizationalUnit -Server $Server -Identity $Identity -Properties ProtectedFromAccidentalDeletion).ProtectedFromAccidentalDeletion"
        def script(value):
            return f"""
$Identity = {dn}
$ADS.before = {cap}
Set-ADOrganizationalUnit -Server $Server -Identity $Identity -ProtectedFromAccidentalDeletion ${value}
$ADS.after = {cap}
$ADS.compliant = ($ADS.after -eq ${value})
"""
        verify = f"""
$Identity = {dn}
$ADS.after = {cap}
$ADS.compliant = ($ADS.after -eq $true)
"""
        target = obj.distinguished_name or obj.name
        title = f"Protéger l'OU {obj.name} contre la suppression accidentelle"
        return RemediationStep(
            title=title, risk="low", prerequisites=[],
            script=wrap("remediation", self.id, title, target, script("true")),
            rollback_script=wrap("rollback", self.id, "Rollback: " + title, target, script("false")),
            verification_script=wrap("verification", self.id, "Verify: " + title, target, verify),
            explanation=[{"command": "Set-ADOrganizationalUnit -ProtectedFromAccidentalDeletion $true",
                          "explanation": "Ajoute l'ACE de refus de suppression (Everyone) sur l'OU."}],
            changes=[{"object": target, "attribute": "ProtectedFromAccidentalDeletion", "before": False, "after": True}])


@register
class KeyAdminsFullControl(Check):
    id = "ADS-ACL-012"
    title = "Key Admins / Enterprise Key Admins en contrôle total sur la racine du domaine"
    category = "permissions"
    severity = "high"
    description = "Une ACE GenericAll sur la racine du domaine est accordée à un SID se terminant par -526 (Key Admins) ou -527 (Enterprise Key Admins)."
    technical_details = ("Un adprep /domainprep lancé depuis le média Windows Server 2016 accorde par erreur le contrôle total du domaine à Enterprise Key Admins "
                         "(KB 4469393, KB 4033233) au lieu du seul droit d'écriture sur msDS-KeyCredentialLink. Dans un domaine enfant, l'ACE désigne même "
                         "un SID -527 inexistant. Ces groupes ne sont pas protégés par AdminSDHolder.")
    risk = "Un membre de Key Admins / Enterprise Key Admins peut s'octroyer DCSync et prendre le contrôle du domaine."
    business_risk = "Compromission du domaine par un groupe peu surveillé."
    detection = "ACE Allow GenericAll sur l'objet domaine pour un SID dont le RID est 526 ou 527."
    recommendation = ("Placer le rôle d'émulateur PDC sur un DC Windows Server 2016 ou plus récent : la correction est alors appliquée automatiquement ; "
                      "à défaut, remplacer l'ACE par ReadProperty/WriteProperty sur msDS-KeyCredentialLink.")
    references = [{"title": "Domain-wide updates performed by adprep (Microsoft Learn)",
                   "url": "https://learn.microsoft.com/windows-server/identity/ad-ds/deploy/domain-wide-updates"}]
    requires = ("acls",)
    collection_commands = [ACL_CMD]
    regression_risk = "Faible : Windows Hello for Business n'a besoin que de l'écriture sur msDS-KeyCredentialLink."
    validation_procedure = "Plus d'ACE GenericAll pour -526 / -527 sur la racine du domaine."

    def evaluate(self, ctx):
        objs = []
        for acl in ctx.snapshot.acls:
            if acl.object_type != "domain":
                continue
            for ace in acl.aces:
                rights = {r.strip() for r in ace.rights.split(",")}
                if ace.type == "Allow" and "GenericAll" in rights and sid_rid(ace.trustee_sid) in (526, 527):
                    objs.append(ace_obj(acl, ace, "GenericAll (ACE adprep 2016)", ctx))
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        body = """
# Méthode recommandée (correction automatique) : héberger le rôle d'émulateur PDC sur un DC Windows Server 2016 ou plus récent.
Get-ADDomain | Select-Object PDCEmulator
Get-ADDomainController -Filter * | Select-Object HostName, OperatingSystem
# Move-ADDirectoryServerOperationMasterRole -Identity <DC 2016+> -OperationMasterRole PDCEmulator
# Puis relancer un audit : l'ACE GenericAll doit avoir disparu au profit d'une ACE limitée à msDS-KeyCredentialLink.
"""
        return manual_step(self.id, "Corriger l'ACE Key Admins de la racine du domaine", obj.distinguished_name or obj.name, body, risk="medium",
                           prerequisites=["Disposer d'un DC Windows Server 2016 ou plus récent."],
                           explanation=[{"command": "Get-ADDomain / Get-ADDomainController", "explanation": "Identifie le PDC actuel et les DC éligibles."}])
