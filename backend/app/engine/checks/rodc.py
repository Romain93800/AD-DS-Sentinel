"""G (suite). Contrôleurs de domaine en lecture seule (RODC) : stratégie de réplication des mots de passe.

Attributes (Microsoft Learn, AD schema): msDS-RevealOnDemandGroup, msDS-NeverRevealGroup (DN lists on the RODC
computer object), msDS-RevealedUsers (DN-Binary, accounts whose secrets are cached on the RODC), msDS-KrbTgtLink.
Groups: Allowed RODC Password Replication Group (RID 571, empty by default) and Denied RODC Password Replication
Group (RID 572: Cert Publishers, Domain Admins, Domain Controllers, Enterprise Admins, Group Policy Creator Owners,
Read-only Domain Controllers, Schema Admins by default).
"""
from __future__ import annotations

import re

from ...collector.snapshot import DomainController
from ...powershell.literals import comment_safe, q
from ...powershell.templates import wrap
from ..base import AnalysisContext, Check, CheckOutcome, ObjectFinding, RemediationStep
from ..registry import register
from ._common import REF, manual_step, remove_group_member_step

RODC_CMD = ("Get-ADComputer <RODC> -Properties msDS-RevealOnDemandGroup, msDS-NeverRevealGroup, msDS-RevealedUsers, msDS-KrbTgtLink")
REF_RODC = {"title": "Read-only domain controllers - password replication policy (Microsoft Learn)",
            "url": "https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-groups#denied-rodc-password-replication-group"}
DEFAULT_NEVER_REVEAL = {"administrators": "Administrators", "server_operators": "Server Operators", "backup_operators": "Backup Operators",
                        "account_operators": "Account Operators", "denied_rodc_prg": "Denied RODC Password Replication Group"}


def rodcs(ctx: AnalysisContext) -> list[DomainController]:
    return [dc for dc in ctx.snapshot.domain_controllers if dc.is_read_only]


def rodc_obj(dc: DomainController, attribute: str, current, recommended, **details) -> ObjectFinding:
    return ObjectFinding(name=dc.name, object_type="readOnlyDomainController", distinguished_name=dc.computer_dn, attribute=attribute,
                         current_value=current, recommended_value=recommended, details={"hostname": dc.hostname, **details})


def tier0_group_dns(ctx: AnalysisContext) -> set[str]:
    from ..base import TIER0_GROUP_KEYS
    return {g.dn.lower() for g in ctx.snapshot.privileged_groups if g.key in TIER0_GROUP_KEYS}


def multivalue_step(check_id: str, obj: ObjectFinding, *, attribute: str, value: str, add: bool, title: str, why: str,
                    prerequisites: list[str]) -> RemediationStep:
    """Add or remove one DN value of a multi-valued attribute on the RODC computer object, with symmetric rollback."""
    dn, attr, val = q(obj.distinguished_name or "", "dn"), q(attribute, "attribute"), q(value, "dn")
    cap = "@((Get-ADObject -Server $Server -Identity $Identity -Properties $Attr).$Attr)"
    op, inv = ("Add", "Remove") if add else ("Remove", "Add")
    def body(o, expect_present):
        return f"""
$Identity = {dn}
$Attr = {attr}
$Value = {val}
$ADS.before = {cap}
Set-ADObject -Server $Server -Identity $Identity -{o} @{{ $Attr = $Value }}
$ADS.after = {cap}
$ADS.compliant = ({'' if expect_present else '-not '}($ADS.after -contains $Value))
"""
    verify = f"""
$Identity = {dn}
$Attr = {attr}
$Value = {val}
$ADS.after = {cap}
$ADS.compliant = ({'' if add else '-not '}($ADS.after -contains $Value))
"""
    target = obj.distinguished_name or obj.name
    return RemediationStep(
        title=title, risk="medium", prerequisites=prerequisites,
        script=wrap("remediation", check_id, title, target, body(op, add)),
        rollback_script=wrap("rollback", check_id, "Rollback: " + title, target, body(inv, not add)),
        verification_script=wrap("verification", check_id, "Verify: " + title, target, verify),
        explanation=[{"command": f"Set-ADObject -{op} @{{ {attribute} = <DN> }}", "explanation": why},
                     {"command": f"Set-ADObject -{inv} (rollback)", "explanation": "Le retour arrière annule exactement cette valeur."}],
        changes=[{"object": target, "attribute": attribute, "before": "(absent)" if add else value, "after": value if add else "(retiré)"}])


class _RodcCheck(Check):
    category = "privileged"
    requires = ("domain_controllers", "privileged_groups")
    collection_commands = [RODC_CMD]
    references = [REF_RODC, REF["privileged"]]

    def evaluate_rodcs(self, ctx, items: list[DomainController]) -> list[ObjectFinding]:  # pragma: no cover - abstract
        raise NotImplementedError

    def evaluate(self, ctx):
        found = rodcs(ctx)
        if not found:
            return CheckOutcome("pass", message="Aucun contrôleur de domaine en lecture seule.")
        readable = [dc for dc in found if dc.rodc is not None]
        unknown = [dc.name for dc in found if dc.rodc is None]
        if not readable:
            return CheckOutcome("not_evaluated", message="Attributs des RODC non lus : " + ", ".join(unknown))
        objs = self.evaluate_rodcs(ctx, readable)
        return CheckOutcome("fail" if objs else "pass", objs,
                            message=f"RODC non évalué(s) : {', '.join(unknown)}" if unknown else None)


@register
class RodcRevealOnDemandPrivileged(_RodcCheck):
    id = "ADS-PRV-013"
    title = "Comptes privilégiés autorisés à être mis en cache sur un RODC"
    severity = "high"
    description = "msDS-RevealOnDemandGroup d'un RODC désigne un groupe ou un compte Tier 0 (ou le groupe « Allowed RODC » contient des comptes Tier 0)."
    technical_details = ("Les comptes autorisés voient leur secret mis en cache sur le RODC lors de leur connexion. Un RODC est souvent placé dans un site "
                         "moins sûr : sa compromission livrerait les hash de ces comptes privilégiés.")
    risk = "Vol des identifiants d'administrateurs par compromission d'un RODC."
    business_risk = "Compromission du domaine depuis une agence."
    detection = "Valeur de msDS-RevealOnDemandGroup égale au DN d'un groupe ou d'un compte Tier 0, ou groupe Allowed RODC contenant un compte Tier 0."
    recommendation = "Retirer ces valeurs : seuls les comptes des utilisateurs du site doivent pouvoir être mis en cache."
    regression_risk = "Faible : les administrateurs ne pourront plus ouvrir de session hors ligne du hub sur ce site."
    validation_procedure = "msDS-RevealOnDemandGroup ne référence plus aucun objet Tier 0."

    def evaluate_rodcs(self, ctx, items):
        t0 = tier0_group_dns(ctx)
        allowed = ctx.groups_by_key.get("allowed_rodc_prg")
        allowed_has_t0 = bool(allowed and any(ctx.is_tier0(m.dn, m.sid) for m in allowed.effective_members))
        objs = []
        for dc in items:
            for dn in dc.rodc.reveal_on_demand:
                low = dn.lower()
                if low in t0 or ctx.is_tier0(dn):
                    objs.append(rodc_obj(dc, "msDS-RevealOnDemandGroup", dn, "(retiré)", value=dn))
                elif allowed and low == allowed.dn.lower() and allowed_has_t0:
                    objs.append(rodc_obj(dc, "msDS-RevealOnDemandGroup", f"{dn} (contient des comptes Tier 0)", "membres Tier 0 retirés du groupe",
                                         value=dn, via_allowed_group=True))
        return objs

    def remediation(self, obj, ctx):
        if obj.details.get("via_allowed_group"):
            g = ctx.groups_by_key["allowed_rodc_prg"]
            body = f"""
# Membres Tier 0 du groupe « Allowed RODC Password Replication Group » à retirer :
Get-ADGroupMember -Identity {q(g.dn, 'dn')} -Recursive | Select-Object Name, objectClass, distinguishedName
"""
            return manual_step(self.id, "Retirer les comptes Tier 0 du groupe Allowed RODC", g.dn, body, risk="medium",
                               prerequisites=["Identifier les membres Tier 0 (directs ou imbriqués)."],
                               explanation=[{"command": "Get-ADGroupMember -Recursive", "explanation": "Liste les membres effectifs du groupe."}])
        return multivalue_step(self.id, obj, attribute="msDS-RevealOnDemandGroup", value=obj.details["value"], add=False,
                               title=f"Interdire la mise en cache de {obj.details['value'].split(',')[0][3:]} sur {obj.name}",
                               why="Retire le groupe ou compte privilégié de la liste des secrets réplicables vers ce RODC.",
                               prerequisites=["Les secrets déjà mis en cache restent sur le RODC : traiter aussi ADS-PRV-014."])


@register
class RodcPrivilegedRevealed(_RodcCheck):
    id = "ADS-PRV-014"
    title = "Secrets de comptes privilégiés mis en cache sur un RODC"
    severity = "critical"
    description = "msDS-RevealedUsers d'un RODC contient un compte Tier 0 : son hash est stocké sur le RODC."
    technical_details = "Le secret d'un compte révélé reste dans la base du RODC jusqu'au prochain changement de mot de passe du compte."
    risk = "Récupération du hash d'un administrateur par quiconque compromet ou vole le RODC."
    business_risk = "Compromission du domaine."
    detection = "DN présent dans msDS-RevealedUsers ET compte membre effectif d'un groupe Tier 0."
    recommendation = "Réinitialiser le mot de passe des comptes concernés puis corriger la stratégie de réplication (ADS-PRV-013, ADS-PRV-015)."
    regression_risk = "Faible : changement de mot de passe des comptes concernés."
    validation_procedure = "Le compte n'apparaît plus dans msDS-RevealedUsers après changement de mot de passe et correction de la stratégie."

    def evaluate_rodcs(self, ctx, items):
        objs = []
        for dc in items:
            for dn in dc.rodc.revealed_users:
                u = ctx.users_by_dn.get(dn.lower())
                if ctx.is_tier0(dn, u.sid if u else None):
                    objs.append(rodc_obj(dc, "msDS-RevealedUsers", dn, "(secret non mis en cache)", account=dn))
        return objs

    def remediation(self, obj, ctx):
        acct = q(str(obj.details["account"]), "dn")
        body = f"""
# Le secret de ce compte est présent sur le RODC {comment_safe(obj.name)}. Le changer invalide la copie en cache.
Get-ADUser -Identity {acct} -Properties pwdLastSet, servicePrincipalName
# Réinitialiser le mot de passe (deux fois pour krbtgt via la procédure dédiée) : Set-ADAccountPassword -Identity <DN> -Reset
"""
        return manual_step(self.id, f"Changer le mot de passe du compte révélé sur {obj.name}", str(obj.details["account"]), body, risk="medium",
                           prerequisites=["Corriger d'abord la stratégie de réplication pour éviter une nouvelle mise en cache."],
                           explanation=[{"command": "Set-ADAccountPassword -Reset (procédure)", "explanation": "Rend inutilisable le secret stocké sur le RODC."}])


@register
class RodcNeverRevealIncomplete(_RodcCheck):
    id = "ADS-PRV-015"
    title = "Protection « jamais réplicables » incomplète sur un RODC"
    severity = "high"
    description = "msDS-NeverRevealGroup d'un RODC ne contient plus l'un de ses groupes par défaut (Administrators, opérateurs, Denied RODC)."
    technical_details = ("La liste « refusés » prime sur la liste « autorisés » : elle garantit que les secrets des groupes privilégiés ne seront jamais "
                         "répliqués vers le RODC, même en cas d'erreur dans la liste autorisée.")
    risk = "Mise en cache possible de comptes privilégiés sur le RODC."
    business_risk = "Exposition d'identifiants d'administration sur un site moins sûr."
    detection = "Groupe par défaut (Administrators, Server/Backup/Account Operators, Denied RODC Password Replication Group) absent de msDS-NeverRevealGroup."
    recommendation = "Rétablir les groupes manquants dans msDS-NeverRevealGroup."
    regression_risk = "Aucun."
    validation_procedure = "Les cinq groupes par défaut figurent dans msDS-NeverRevealGroup."

    def evaluate_rodcs(self, ctx, items):
        objs = []
        for dc in items:
            present = {d.lower() for d in dc.rodc.never_reveal}
            for key, label in DEFAULT_NEVER_REVEAL.items():
                g = ctx.groups_by_key.get(key)
                if g and g.dn.lower() not in present:
                    objs.append(rodc_obj(dc, "msDS-NeverRevealGroup", f"{label} absent", label, value=g.dn))
        return objs

    def remediation(self, obj, ctx):
        return multivalue_step(self.id, obj, attribute="msDS-NeverRevealGroup", value=obj.details["value"], add=True,
                               title=f"Rétablir « {obj.recommended_value} » dans la liste jamais réplicable de {obj.name}",
                               why="Ajoute le groupe à la liste des comptes dont le secret ne sera jamais répliqué vers ce RODC.",
                               prerequisites=[])


@register
class RodcAllowedGroupNotEmpty(_RodcCheck):
    id = "ADS-PRV-016"
    title = "Groupe « Allowed RODC Password Replication Group » non vide"
    severity = "low"
    description = "Le groupe global d'autorisation de mise en cache, valable pour tous les RODC, contient des membres."
    technical_details = ("Ce groupe (RID 571, vide par défaut) autorise la mise en cache de ses membres sur TOUS les RODC du domaine. "
                         "Les autorisations doivent plutôt être définies RODC par RODC (msDS-RevealOnDemandGroup).")
    risk = "Secrets mis en cache sur des RODC qui n'en ont pas besoin."
    business_risk = "Exposition inutile d'identifiants."
    detection = "Membre direct du groupe RID 571."
    recommendation = "Vider le groupe et déclarer les comptes autorisés dans la stratégie propre à chaque RODC."
    regression_risk = "Moyen : les utilisateurs concernés ne pourront plus ouvrir de session via un RODC si le lien WAN est coupé."
    validation_procedure = "Le groupe Allowed RODC Password Replication Group est vide."

    def evaluate_rodcs(self, ctx, items):
        g = ctx.groups_by_key.get("allowed_rodc_prg")
        if g is None:
            return []
        return [ObjectFinding(name=m.name or m.dn.split(",")[0][3:], object_type=m.object_class or "unknown", distinguished_name=m.dn,
                              sid=m.sid, attribute=f"membre de {g.name}", current_value="membre direct", recommended_value="non membre",
                              details={"group_dn": g.dn, "group_name": g.name}) for m in g.direct_members]

    def remediation(self, obj, ctx):
        return remove_group_member_step(self.id, group_dn=obj.details["group_dn"], group_name=obj.details["group_name"],
                                        member_dn=obj.distinguished_name or "", member_name=obj.name, risk="medium",
                                        prerequisites=["Déclarer d'abord ce membre dans msDS-RevealOnDemandGroup des seuls RODC qui en ont besoin."],
                                        why="Retire le membre de l'autorisation globale de mise en cache.")


@register
class RodcDeniedGroupIncomplete(_RodcCheck):
    id = "ADS-PRV-017"
    title = "Groupe « Denied RODC Password Replication Group » incomplet"
    severity = "medium"
    description = "Le groupe des comptes jamais réplicables vers les RODC ne contient plus l'un de ses membres par défaut."
    technical_details = ("Membres par défaut (RID 572) : Cert Publishers, Domain Admins, Domain Controllers, Enterprise Admins, "
                         "Group Policy Creator Owners, Read-only Domain Controllers, Schema Admins.")
    risk = "Mise en cache possible de comptes privilégiés sur les RODC."
    business_risk = "Exposition d'identifiants d'administration."
    detection = "Membre par défaut absent des membres directs du groupe RID 572."
    recommendation = "Rétablir les membres manquants."
    regression_risk = "Aucun."
    validation_procedure = "Les sept membres par défaut figurent dans le groupe."

    def expected(self, ctx) -> dict[str, str]:
        d = ctx.domain_sid
        out = {f"{d}-517": "Cert Publishers", f"{d}-512": "Domain Admins", f"{d}-516": "Domain Controllers",
               f"{d}-520": "Group Policy Creator Owners", f"{d}-521": "Read-only Domain Controllers"}
        for key, label in (("enterprise_admins", "Enterprise Admins"), ("schema_admins", "Schema Admins")):
            g = ctx.groups_by_key.get(key)
            if g:
                out[g.sid] = label   # forest root domain groups
        return out

    def evaluate_rodcs(self, ctx, items):
        g = ctx.groups_by_key.get("denied_rodc_prg")
        if g is None:
            return []
        present = {m.sid for m in g.direct_members if m.sid}
        return [ObjectFinding(name=g.name, object_type="group", distinguished_name=g.dn, sid=sid, attribute="member",
                              current_value=f"{label} absent", recommended_value=label, details={"group_dn": g.dn, "missing_sid": sid})
                for sid, label in self.expected(ctx).items() if sid not in present]

    def remediation(self, obj, ctx):
        g, sid = q(obj.details["group_dn"], "dn"), q(obj.details["missing_sid"], "sid")
        members = "@((Get-ADGroup -Server $Server -Identity $Group -Properties member).member)"
        resolve = "(Get-ADObject -Server $Server -Filter \"objectSid -eq '$Sid'\" -IncludeDeletedObjects:$false).DistinguishedName"
        def body(add):
            return f"""
$Group = {g}
$Sid = {sid}
$ADS.before = {members}
{'Add' if add else 'Remove'}-ADGroupMember -Server $Server -Identity $Group -Members $Sid{'' if add else ' -Confirm:$false'}
$ADS.after = {members}
$MemberDn = {resolve}
$ADS.compliant = {'' if add else '-not '}($MemberDn -and ($ADS.after -contains $MemberDn))
"""
        title = f"Rétablir « {obj.recommended_value} » dans {obj.name}"
        return RemediationStep(
            title=title, risk="low", prerequisites=[],
            script=wrap("remediation", self.id, title, obj.details["group_dn"], body(True)),
            rollback_script=wrap("rollback", self.id, "Rollback: " + title, obj.details["group_dn"], body(False)),
            verification_script=wrap("verification", self.id, "Verify: " + title, obj.details["group_dn"],
                                     body(True).replace(f"Add-ADGroupMember -Server $Server -Identity $Group -Members $Sid\n", "")),
            explanation=[{"command": "Add-ADGroupMember -Members <SID>", "explanation": "Réintègre le groupe par défaut parmi les comptes jamais réplicables."}],
            changes=[{"object": obj.details["group_dn"], "attribute": "member", "before": "(absent)", "after": obj.recommended_value}])


@register
class OrphanRodcKrbtgt(Check):
    id = "ADS-PRV-018"
    title = "Comptes krbtgt de RODC orphelins"
    category = "privileged"
    severity = "low"
    description = "Comptes krbtgt_<n> qui ne sont plus rattachés à aucun RODC existant."
    technical_details = ("Chaque RODC dispose de son propre compte krbtgt_<n> (lié par msDS-KrbTgtLink). Après la suppression d'un RODC sans nettoyage, "
                         "le compte subsiste avec ses clés : s'il a été volé avec le RODC, il reste une trace inutile et à surveiller.")
    risk = "Comptes de service Kerberos orphelins, potentiellement compromis avec un RODC retiré."
    business_risk = "Hygiène de l'annuaire."
    detection = "sAMAccountName de la forme krbtgt_<nombre> non référencé par msDS-KrbTgtLink d'un RODC."
    recommendation = "Vérifier qu'aucun RODC n'utilise le compte, puis le supprimer."
    references = [REF_RODC]
    requires = ("users", "domain_controllers")
    collection_commands = [RODC_CMD, "Get-ADUser -Filter \"sAMAccountName -like 'krbtgt_*'\""]
    regression_risk = "Faible si aucun RODC ne l'utilise."
    validation_procedure = "Plus aucun compte krbtgt_<n> sans RODC associé."

    def evaluate(self, ctx):
        accounts = [u for u in ctx.snapshot.users if re.fullmatch(r"krbtgt_\d+", u.sam, re.I)]
        found = rodcs(ctx)
        if found and all(dc.rodc is None or not dc.rodc.krbtgt_link for dc in found):
            return CheckOutcome("not_evaluated", message="Lien msDS-KrbTgtLink des RODC non lu : impossible d'identifier les comptes orphelins.")
        links = {dc.rodc.krbtgt_link.lower() for dc in found if dc.rodc and dc.rodc.krbtgt_link}
        objs = [ObjectFinding(name=u.sam, object_type="user", distinguished_name=u.dn, sid=u.sid, attribute="msDS-KrbTgtLinkBl",
                              current_value="aucun RODC associé", recommended_value="compte supprimé")
                for u in accounts if u.dn.lower() not in links]
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        dn = q(obj.distinguished_name or "", "dn")
        body = f"""
Get-ADUser -Identity {dn} -Properties msDS-KrbTgtLinkBl, whenCreated, pwdLastSet
Get-ADDomainController -Filter {{ IsReadOnly -eq $true }} | Select-Object Name, ComputerObjectDN
# Si aucun RODC ne référence ce compte : supprimer le compte (Utilisateurs et ordinateurs AD), après sauvegarde.
"""
        return manual_step(self.id, f"Supprimer le compte orphelin {obj.name}", obj.distinguished_name or obj.name, body, risk="low",
                           prerequisites=["Confirmer que le RODC correspondant a bien été retiré."],
                           explanation=[{"command": "Get-ADUser -Properties msDS-KrbTgtLinkBl", "explanation": "Vérifie l'absence de RODC lié."}])


@register
class PrivilegedMailEnabled(Check):
    id = "ADS-PRV-019"
    title = "Comptes privilégiés disposant d'une adresse de messagerie"
    category = "privileged"
    severity = "low"
    description = "Comptes utilisateurs Tier 0 dont l'attribut mail est renseigné."
    technical_details = ("Un compte d'administration ne devrait pas recevoir de courriel : la messagerie et la navigation sont les principaux vecteurs "
                         "d'hameçonnage. La présence d'une adresse indique souvent un compte utilisé à la fois pour l'administration et le quotidien.")
    risk = "Compromission d'un compte administrateur par hameçonnage."
    business_risk = "Compromission du domaine depuis un simple courriel."
    detection = "Membre effectif Tier 0, activé, attribut mail non vide."
    recommendation = "Séparer comptes d'administration (sans messagerie) et comptes bureautiques."
    references = [REF["privileged"]]
    requires = ("users", "privileged_groups")
    collection_commands = ["Get-ADUser -Filter * -Properties mail"]
    regression_risk = "Faible."
    validation_procedure = "Plus aucun compte Tier 0 avec une adresse de messagerie."

    def evaluate(self, ctx):
        if not any("mail" in u.model_fields_set for u in ctx.snapshot.users):
            return CheckOutcome("not_evaluated", message="Attribut mail non collecté (collecteur antérieur).")
        objs = [ObjectFinding(name=u.sam, object_type="user", distinguished_name=u.dn, sid=u.sid, attribute="mail", current_value=u.mail,
                              recommended_value="(vide) - compte dédié à l'administration")
                for u in ctx.snapshot.users if u.enabled and u.mail and ctx.is_tier0(u.dn, u.sid)]
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        dn = q(obj.distinguished_name or "", "dn")
        body = f"""
Get-ADUser -Identity {dn} -Properties mail, proxyAddresses, msExchMailboxGuid
# Créer un compte bureautique distinct pour la messagerie du titulaire, puis retirer la boîte aux lettres et l'attribut mail du compte d'administration.
"""
        return manual_step(self.id, f"Séparer la messagerie du compte d'administration {obj.name}", obj.distinguished_name or obj.name, body,
                           risk="low", prerequisites=["Le titulaire dispose d'un compte bureautique séparé."],
                           explanation=[{"command": "Get-ADUser -Properties mail, proxyAddresses", "explanation": "Vérifie la configuration de messagerie du compte."}])
