"""G. Comptes et groupes privilégiés."""
from __future__ import annotations

from ...collector.snapshot import Member, PrivilegedGroup
from ...powershell.literals import comment_safe, q
from ...powershell.templates import wrap
from ..base import TIER0_GROUP_KEYS, AnalysisContext, Check, CheckOutcome, ObjectFinding, RemediationStep, sid_rid
from ..registry import register
from . import fmt_days
from ._common import REF, manual_step, remove_group_member_step

GROUP_CMD = "Get-ADGroup <groupe> -Properties member ; résolution récursive des membres (chemin d'imbrication conservé)"


def member_obj(g: PrivilegedGroup, m: Member, ctx: AnalysisContext, **details) -> ObjectFinding:
    direct = not m.path
    return ObjectFinding(name=m.name or m.dn.split(",")[0][3:], object_type=m.object_class or "unknown",
                         distinguished_name=m.dn, sid=m.sid, attribute=f"membre de {g.name}",
                         current_value="membre direct" if direct else "membre via " + " → ".join(p.split(",")[0][3:] for p in m.path),
                         recommended_value="non membre",
                         details={"group_key": g.key, "group_dn": g.dn, "group_name": g.name, "direct": direct,
                                  "path": m.path, "enabled": m.enabled, **details})


class _MembershipCheck(Check):
    category = "privileged"
    requires = ("privileged_groups",)
    collection_commands = [GROUP_CMD]
    references = [REF["privileged"]]
    regression_risk = "Moyen : vérifier les tâches et services exécutés sous les comptes retirés."
    validation_procedure = "Le compte ne doit plus apparaître parmi les membres (directs ou effectifs) du groupe."
    removal_risk = "high"

    def remediation(self, obj, ctx):
        d = obj.details
        if not d.get("direct"):
            body = f"""
# Membre indirect : retirer le groupe intermédiaire ou le compte du groupe imbriqué.
# Chemin : {comment_safe(" -> ".join(d.get("path") or []))}
Get-ADGroupMember -Identity {q(d["group_dn"], "dn")} | Select-Object Name, objectClass, distinguishedName
"""
            return manual_step(self.id, f"Revoir l'imbrication donnant {d['group_name']} à {obj.name}", obj.distinguished_name or obj.name,
                               body, risk="medium", prerequisites=["Analyser l'impact sur les autres membres du groupe imbriqué."],
                               explanation=[{"command": "Get-ADGroupMember", "explanation": "Liste les membres directs pour décider où couper la chaîne."}])
        return remove_group_member_step(self.id, group_dn=d["group_dn"], group_name=d["group_name"],
                                        member_dn=obj.distinguished_name or "", member_name=obj.name, risk=self.removal_risk,
                                        prerequisites=self.removal_prerequisites(obj, ctx),
                                        why="Retire l'appartenance directe ; les autres appartenances du compte sont conservées.")

    def removal_prerequisites(self, obj, ctx) -> list[str]:
        return ["Valider avec le titulaire que ce privilège n'est plus nécessaire."]


@register
class DomainAdminsSize(_MembershipCheck):
    id = "ADS-PRV-001"
    title = "Nombre excessif de membres dans Domain Admins"
    severity = "medium"
    description = "Domain Admins compte plus de « domain_admins_max_members » membres effectifs (utilisateurs)."
    technical_details = "Chaque membre de Domain Admins dispose du contrôle total du domaine ; leur nombre doit être minimal et justifié."
    risk = "Surface d'attaque proportionnelle au nombre de comptes à privilèges."
    business_risk = "Probabilité accrue de compromission totale."
    detection = "Nombre de membres effectifs de type utilisateur > seuil."
    recommendation = "Réduire aux seuls administrateurs du domaine ; déléguer les tâches courantes avec des droits ciblés (tiering)."

    def evaluate(self, ctx):
        g = ctx.groups_by_key.get("domain_admins")
        if not g:
            return CheckOutcome("not_evaluated", message="Groupe Domain Admins non collecté.")
        users = [m for m in g.effective_members if (m.object_class or "") == "user"]
        limit = ctx.settings["domain_admins_max_members"]
        if len(users) <= limit:
            return CheckOutcome("pass", evidence={"members": len(users), "threshold": limit})
        objs = [member_obj(g, m, ctx) for m in users]
        return CheckOutcome("fail", objs, message=f"{len(users)} membres effectifs (seuil : {limit}).",
                            evidence={"members": len(users), "threshold": limit})

    def removal_prerequisites(self, obj, ctx):
        return ["Conserver au moins deux comptes d'administration du domaine actifs.",
                "Valider avec le titulaire et prévoir une délégation ciblée pour ses tâches courantes."]


@register
class SchemaAdminsNotEmpty(_MembershipCheck):
    id = "ADS-PRV-002"
    title = "Schema Admins n'est pas vide"
    severity = "medium"
    description = "Le groupe Schema Admins contient des membres en dehors d'une opération de modification du schéma."
    technical_details = "Une modification du schéma est irréversible et affecte toute la forêt ; Microsoft recommande de laisser ce groupe vide."
    risk = "Modification malveillante ou accidentelle du schéma (persistance, déni de service)."
    business_risk = "Corruption irréversible de la forêt."
    detection = "Au moins un membre effectif dans Schema Admins."
    recommendation = "Vider le groupe ; n'y ajouter un compte que pour la durée d'une opération planifiée."
    removal_risk = "medium"

    def evaluate(self, ctx):
        g = ctx.groups_by_key.get("schema_admins")
        if not g:
            return CheckOutcome("not_evaluated", message="Groupe Schema Admins non collecté (forêt racine requise).")
        objs = [member_obj(g, m, ctx) for m in g.effective_members]
        return CheckOutcome("fail" if objs else "pass", objs)


@register
class EnterpriseAdminsMembers(_MembershipCheck):
    id = "ADS-PRV-003"
    title = "Enterprise Admins contient des membres permanents"
    severity = "medium"
    description = "Enterprise Admins contient d'autres membres que le compte Administrator intégré de la forêt racine."
    technical_details = "Enterprise Admins est administrateur de tous les domaines de la forêt. Son appartenance doit être temporaire (juste-à-temps)."
    risk = "Compromission de toute la forêt via un seul compte."
    business_risk = "Perte de contrôle de l'ensemble des domaines."
    detection = "Membre effectif dont le RID ≠ 500."
    recommendation = "Retirer les membres permanents ; utiliser une élévation temporaire (PAM, appartenance à durée limitée)."
    removal_risk = "medium"

    def evaluate(self, ctx):
        g = ctx.groups_by_key.get("enterprise_admins")
        if not g:
            return CheckOutcome("not_evaluated", message="Groupe Enterprise Admins non collecté.")
        objs = [member_obj(g, m, ctx) for m in g.effective_members if sid_rid(m.sid) != 500]
        return CheckOutcome("fail" if objs else "pass", objs)


@register
class OperatorGroups(_MembershipCheck):
    id = "ADS-PRV-004"
    title = "Membres dans les groupes d'opérateurs intégrés"
    severity = "high"
    description = "Account Operators, Server Operators, Backup Operators ou Print Operators contiennent des membres."
    technical_details = ("Ces groupes hérités donnent des chemins directs vers Domain Admins : connexion locale aux DC, chargement de pilotes (Print Operators), "
                         "sauvegarde de NTDS.dit (Backup Operators), modification de services (Server Operators), gestion des comptes (Account Operators).")
    risk = "Élévation de privilèges vers administrateur du domaine."
    business_risk = "Compromission complète du domaine par des comptes perçus comme peu privilégiés."
    detection = "Au moins un membre effectif dans l'un de ces groupes."
    recommendation = "Vider ces groupes et remplacer par des délégations ciblées."

    def evaluate(self, ctx):
        objs = []
        found = False
        for key in ("account_operators", "server_operators", "backup_operators", "print_operators"):
            g = ctx.groups_by_key.get(key)
            if g:
                found = True
                objs += [member_obj(g, m, ctx) for m in g.effective_members]
        if not found:
            return CheckOutcome("not_evaluated", message="Groupes d'opérateurs non collectés.")
        return CheckOutcome("fail" if objs else "pass", objs)

    def removal_prerequisites(self, obj, ctx):
        prereq = ["Identifier les tâches réalisées grâce à ce groupe et créer une délégation équivalente et restreinte."]
        if obj.details.get("group_key") == "backup_operators":
            prereq.append("Vérifier que le logiciel de sauvegarde n'utilise pas ce compte (sinon le déplacer vers un compte de service dédié Tier 0).")
        return prereq


@register
class PrivilegedServiceAccounts(_MembershipCheck):
    id = "ADS-PRV-005"
    title = "Comptes de service privilégiés"
    severity = "critical"
    description = "Comptes utilisateurs portant un SPN et membres effectifs d'un groupe Tier 0."
    technical_details = "Un tel compte est Kerberoastable : son mot de passe peut être cassé hors ligne par n'importe quel utilisateur, donnant directement les droits Tier 0."
    risk = "Compromission du domaine par Kerberoasting."
    business_risk = "Perte totale de contrôle de l'annuaire."
    detection = "Utilisateur activé avec servicePrincipalName ET membre effectif Tier 0."
    recommendation = "Retirer le compte des groupes privilégiés (déléguer uniquement les droits nécessaires) ou le remplacer par un gMSA."
    requires = ("privileged_groups", "users")

    def evaluate(self, ctx):
        objs = []
        for u in ctx.snapshot.users:
            if not (u.enabled and u.spns and sid_rid(u.sid) != 502):
                continue
            for key, path in ctx.tier0_member_paths.get(u.dn.lower(), []):
                g = ctx.groups_by_key[key]
                m = next((x for x in g.effective_members if x.dn.lower() == u.dn.lower()), None)
                if m:
                    objs.append(member_obj(g, m, ctx, spns=u.spns[:5], password_age=fmt_days(ctx.days_since(u.pwd_last_set))))
        return CheckOutcome("fail" if objs else "pass", objs)

    def removal_prerequisites(self, obj, ctx):
        return ["Inventorier les droits réellement nécessaires au service (SPN : " + ", ".join(obj.details.get("spns", [])) + ").",
                "Prévoir une délégation ciblée avant le retrait, sinon le service peut cesser de fonctionner.",
                "Changer ensuite le mot de passe du compte (il a pu être cassé)."]


@register
class ComputersInPrivilegedGroups(_MembershipCheck):
    id = "ADS-PRV-006"
    title = "Comptes ordinateurs membres de groupes privilégiés"
    severity = "high"
    description = "Des comptes ordinateurs (hors groupes de contrôleurs de domaine) sont membres de groupes Tier 0."
    technical_details = "Tout administrateur local (ou malware SYSTEM) de cette machine dispose alors des privilèges du groupe dans le domaine."
    risk = "Élévation depuis un serveur membre vers administrateur du domaine."
    business_risk = "Compromission du domaine depuis un serveur moins protégé."
    detection = "Membre effectif de classe computer dans un groupe Tier 0."
    recommendation = "Retirer le compte ordinateur du groupe ; utiliser une délégation spécifique si nécessaire."

    def evaluate(self, ctx):
        objs = []
        for key in TIER0_GROUP_KEYS:
            g = ctx.groups_by_key.get(key)
            if g:
                objs += [member_obj(g, m, ctx) for m in g.effective_members if (m.object_class or "") == "computer"
                         and m.dn.lower() not in ctx.dc_computer_dns]
        return CheckOutcome("fail" if objs else "pass", objs)


@register
class DnsAdminsMembers(_MembershipCheck):
    id = "ADS-PRV-007"
    title = "Membres du groupe DnsAdmins"
    severity = "medium"
    description = "Le groupe DnsAdmins contient des membres."
    technical_details = "Un membre de DnsAdmins peut faire charger une DLL arbitraire par le service DNS (ServerLevelPluginDll), exécuté en SYSTEM sur les DC."
    risk = "Exécution de code en SYSTEM sur un contrôleur de domaine."
    business_risk = "Compromission du domaine par des administrateurs réseau."
    detection = "Au moins un membre effectif dans DnsAdmins."
    recommendation = "Limiter DnsAdmins aux comptes Tier 0 ; gérer le DNS via des délégations sur les zones (dnsZone ACL)."

    def evaluate(self, ctx):
        g = ctx.groups_by_key.get("dns_admins")
        if not g:
            return CheckOutcome("not_evaluated", message="Groupe DnsAdmins non collecté (absent si le rôle DNS n'est pas installé).")
        objs = [member_obj(g, m, ctx) for m in g.effective_members if not ctx.is_tier0(m.dn, m.sid)]
        return CheckOutcome("fail" if objs else "pass", objs)


@register
class DisabledPrivilegedMembers(_MembershipCheck):
    id = "ADS-PRV-008"
    title = "Comptes désactivés encore membres de groupes privilégiés"
    severity = "low"
    description = "Des comptes désactivés restent membres de groupes Tier 0."
    technical_details = "Un compte désactivé peut être réactivé par toute personne disposant des droits adéquats et récupère instantanément ses privilèges."
    risk = "Réactivation discrète d'un compte privilégié."
    business_risk = "Hygiène des privilèges, revue des accès."
    detection = "Membre effectif Tier 0 dont enabled = faux."
    recommendation = "Retirer les appartenances privilégiées des comptes désactivés."
    removal_risk = "low"

    def evaluate(self, ctx):
        objs = []
        for key in TIER0_GROUP_KEYS:
            g = ctx.groups_by_key.get(key)
            if g:
                objs += [member_obj(g, m, ctx) for m in g.effective_members if m.enabled is False]
        return CheckOutcome("fail" if objs else "pass", objs)


@register
class NestedPrivilegedGroups(Check):
    id = "ADS-PRV-009"
    title = "Groupes imbriqués dans des groupes privilégiés"
    category = "privileged"
    severity = "medium"
    description = "Des groupes non standard sont membres directs de groupes Tier 0, masquant les membres réellement privilégiés."
    technical_details = "L'imbrication (ex. « Helpdesk » dans Administrators) rend les privilèges invisibles dans les revues et étend le Tier 0 à des équipes non maîtrisées."
    risk = "Membres privilégiés non identifiés."
    business_risk = "Revue des accès inefficace."
    detection = "Membre direct de classe group dans un groupe Tier 0, hors imbrications par défaut (Domain Admins/Enterprise Admins dans Administrators, etc.)."
    recommendation = "Supprimer l'imbrication ou documenter et surveiller le groupe imbriqué comme Tier 0."
    references = [REF["privileged"]]
    requires = ("privileged_groups",)
    collection_commands = [GROUP_CMD]
    regression_risk = "Moyen : les membres du groupe imbriqué perdent leurs privilèges."
    validation_procedure = "Le groupe imbriqué n'est plus membre direct."

    DEFAULT_NESTING = {512, 519, 518, 516, 521, 498}  # DA, EA, SA, DCs, RODCs, ERODCs

    def evaluate(self, ctx):
        objs = []
        for key in TIER0_GROUP_KEYS:
            g = ctx.groups_by_key.get(key)
            if not g:
                continue
            for m in g.direct_members:
                if (m.object_class or "") != "group" or sid_rid(m.sid) in self.DEFAULT_NESTING:
                    continue
                count = sum(1 for em in g.effective_members if m.dn in em.path)
                objs.append(member_obj(g, m, ctx, nested_effective_members=count))
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        d = obj.details
        return remove_group_member_step(self.id, group_dn=d["group_dn"], group_name=d["group_name"],
                                        member_dn=obj.distinguished_name or "", member_name=obj.name, risk="high",
                                        prerequisites=[f"{d.get('nested_effective_members', '?')} compte(s) perdront les privilèges hérités de cette imbrication.",
                                                       "Ajouter directement les comptes qui doivent rester privilégiés avant le retrait."],
                                        why="Supprime l'imbrication du groupe dans le groupe privilégié.")


@register
class PrivilegedOldPasswords(Check):
    id = "ADS-PRV-010"
    title = "Comptes privilégiés avec mot de passe ancien"
    category = "privileged"
    severity = "medium"
    description = "Membres effectifs Tier 0 activés dont le mot de passe a plus de « admin_password_max_age_days » jours."
    technical_details = "Un mot de passe ancien a plus de chances d'avoir fuité (réutilisation, dump d'anciens systèmes) et d'être encore valide."
    risk = "Réutilisation d'identifiants privilégiés compromis."
    business_risk = "Compromission du domaine."
    detection = "Membre effectif Tier 0, activé, pwdLastSet antérieur au seuil (RID 500 traité par ADS-ACC-008)."
    recommendation = "Faire changer le mot de passe par le titulaire ; appliquer une FGPP d'expiration aux comptes d'administration."
    references = [REF["fgpp"]]
    requires = ("privileged_groups", "users")
    collection_commands = [GROUP_CMD, "Get-ADUser -Properties pwdLastSet"]
    regression_risk = "Faible pour un compte humain ; élevé pour un compte de service (voir ADS-PRV-005)."
    validation_procedure = "pwdLastSet postérieur à la correction."

    def evaluate(self, ctx):
        limit = ctx.settings["admin_password_max_age_days"]
        objs = []
        for u in ctx.snapshot.users:
            if not u.enabled or sid_rid(u.sid) in (500, 502) or not ctx.is_tier0(u.dn, u.sid):
                continue
            age = ctx.days_since(u.pwd_last_set)
            if age is None or age > limit:
                objs.append(ObjectFinding(name=u.sam, object_type="user", distinguished_name=u.dn, sid=u.sid,
                                          attribute="pwdLastSet", current_value=u.pwd_last_set or "jamais",
                                          recommended_value=f"< {limit} jours", details={"password_age": fmt_days(age)}))
        return CheckOutcome("fail" if objs else "pass", objs, evidence={"threshold_days": limit})

    def remediation(self, obj, ctx):
        body = f"""
$Identity = {q(obj.distinguished_name or '', 'dn')}
# Demander au titulaire de changer son mot de passe, ou forcer le changement à la prochaine ouverture de session :
# Set-ADUser -Server $Server -Identity $Identity -ChangePasswordAtLogon $true
Get-ADUser -Server $Server -Identity $Identity -Properties pwdLastSet | Select-Object Name, @{{n='pwdLastSet';e={{[DateTime]::FromFileTimeUtc($_.pwdLastSet)}}}}
"""
        return manual_step(self.id, f"Renouveler le mot de passe de {obj.name}", obj.distinguished_name or obj.name, body, risk="low",
                           prerequisites=["Coordination avec le titulaire du compte."],
                           explanation=[{"command": "Set-ADUser -ChangePasswordAtLogon $true", "explanation": "Force le changement à la prochaine ouverture de session interactive."}])


@register
class BuiltinAdminUsed(Check):
    id = "ADS-PRV-011"
    title = "Compte Administrator intégré utilisé récemment"
    category = "privileged"
    severity = "medium"
    description = "Le compte Administrator intégré (RID 500) s'est connecté au cours des « builtin_admin_recent_days » derniers jours."
    technical_details = ("Le compte RID 500 ne peut pas être verrouillé par la stratégie de verrouillage et n'est rattaché à aucune personne : "
                         "son usage courant empêche toute imputabilité. Il doit être réservé à la récupération (compte de secours).")
    risk = "Compte partagé, non nominatif et non verrouillable utilisé au quotidien : cible privilégiée de la pulvérisation de mots de passe."
    business_risk = "Absence d'imputabilité des actions d'administration."
    detection = "RID 500, activé, lastLogonTimestamp plus récent que le seuil."
    recommendation = ("Utiliser des comptes d'administration nominatifs ; mettre le compte Administrator sous enveloppe "
                      "(mot de passe long conservé au coffre) et superviser chacune de ses connexions (événements 4624/4768).")
    references = [REF["privileged"]]
    requires = ("users",)
    collection_commands = ["Get-ADUser -Filter * -Properties lastLogonTimestamp (RID 500)"]
    regression_risk = "Aucun pour la détection ; vérifier qu'aucun service ne s'exécute sous ce compte avant de changer son mot de passe."
    validation_procedure = "Aucune connexion du compte RID 500 dans la période de seuil."

    def evaluate(self, ctx):
        limit = ctx.settings["builtin_admin_recent_days"]
        for u in ctx.snapshot.users:
            if sid_rid(u.sid) == 500 and u.sid.startswith(ctx.domain_sid + "-"):
                last = ctx.days_since(u.last_logon)
                if u.enabled and last is not None and last <= limit:
                    obj = ObjectFinding(name=u.sam, object_type="user", distinguished_name=u.dn, sid=u.sid,
                                        attribute="lastLogonTimestamp", current_value=u.last_logon,
                                        recommended_value=f"aucune connexion depuis {limit} jours", details={"last_logon_days": int(last)})
                    return CheckOutcome("fail", [obj], evidence={"threshold_days": limit})
                return CheckOutcome("pass", evidence={"threshold_days": limit, "last_logon": u.last_logon})
        return CheckOutcome("not_evaluated", message="Compte RID 500 absent du snapshot.")

    def remediation(self, obj, ctx):
        dn = q(obj.distinguished_name or "", "dn")
        body = f"""
# Identifier d'où et par qui le compte est utilisé (sur chaque DC, journal Sécurité) :
Get-ADUser -Identity {dn} -Properties lastLogonTimestamp, pwdLastSet, servicePrincipalName
# Événements à rechercher : 4624 (ouverture de session) et 4768 (TGT) pour ce compte.
# Puis : migrer ces usages vers des comptes nominatifs, renouveler le mot de passe (coffre-fort), superviser chaque connexion.
"""
        return manual_step(self.id, "Cesser l'usage courant du compte Administrator intégré", obj.distinguished_name or obj.name, body,
                           risk="low", prerequisites=["Disposer de comptes d'administration nominatifs opérationnels."],
                           explanation=[{"command": "Get-ADUser -Properties lastLogonTimestamp", "explanation": "Point de départ de l'enquête sur l'usage du compte."}])


@register
class PrivilegedNotProtectedUsers(Check):
    id = "ADS-PRV-012"
    title = "Comptes privilégiés hors du groupe Protected Users"
    category = "privileged"
    severity = "medium"
    description = ("Comptes utilisateurs Tier 0 qui ne sont pas membres de Protected Users (ou groupe absent du domaine). "
                   "Sont exclus : le compte Administrator intégré (compte de secours) et les comptes portant un SPN (comptes de service).")
    technical_details = ("Protected Users (Windows Server 2012 R2+) interdit pour ses membres NTLM, DES/RC4, la délégation Kerberos et la mise en cache "
                         "des identifiants, et limite la durée des TGT à 4 heures.")
    risk = "Identifiants d'administrateurs réutilisables (hash NTLM, TGT longue durée, délégation) après compromission d'un poste."
    business_risk = "Escalade vers le contrôle du domaine depuis un poste compromis."
    detection = "Membre effectif Tier 0, objet utilisateur activé, RID ≠ 500, sans SPN, non membre effectif de Protected Users."
    recommendation = "Ajouter les comptes d'administration à Protected Users après avoir vérifié leur compatibilité (Kerberos AES uniquement)."
    references = [REF["protected_users"]]
    requires = ("users", "privileged_groups")
    collection_commands = [GROUP_CMD]
    regression_risk = ("Moyen : plus d'authentification NTLM, de délégation ni de connexion hors ligne pour ces comptes ; "
                       "un compte dont le mot de passe précède le niveau fonctionnel 2008 n'a pas de clé AES.")
    validation_procedure = "Le compte apparaît parmi les membres effectifs de Protected Users."

    def evaluate(self, ctx):
        pu = ctx.groups_by_key.get("protected_users")
        if pu is None:
            obj = ObjectFinding(name=ctx.domain_name, object_type="domain", distinguished_name=ctx.domain.distinguished_name,
                                attribute="Groupe Protected Users", current_value="absent",
                                recommended_value="présent (émulateur PDC ≥ Windows Server 2012 R2)", details={"group_missing": True})
            return CheckOutcome("fail", [obj], message="Le groupe Protected Users n'existe pas dans le domaine.")
        members = {m.dn.lower() for m in pu.effective_members}
        objs = []
        seen = set()
        for u in ctx.snapshot.users:
            key = u.dn.lower()
            if (key in seen or not u.enabled or sid_rid(u.sid) in (500, 502) or u.spns or key in members
                    or not ctx.is_tier0(u.dn, u.sid)):
                continue
            seen.add(key)
            objs.append(ObjectFinding(name=u.sam, object_type="user", distinguished_name=u.dn, sid=u.sid,
                                      attribute=f"membre de {pu.name}", current_value="non membre", recommended_value="membre",
                                      details={"group_dn": pu.dn, "group_name": pu.name,
                                               "password_age_days": ctx.days_since(u.pwd_last_set),
                                               "groups": [k for k, _ in ctx.tier0_member_paths.get(key, [])]}))
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        if obj.details.get("group_missing"):
            body = """
# Le groupe Protected Users est créé lorsque le rôle d'émulateur PDC est porté par un DC Windows Server 2012 R2 ou plus récent.
Get-ADDomain | Select-Object PDCEmulator, DomainMode
Get-ADDomainController -Filter * | Select-Object HostName, OperatingSystem
# Transférer le rôle PDC vers un DC récent : Move-ADDirectoryServerOperationMasterRole -Identity <DC> -OperationMasterRole PDCEmulator
"""
            return manual_step(self.id, "Créer le groupe Protected Users (transfert du rôle PDC)", ctx.domain_name, body, risk="medium",
                               prerequisites=["Disposer d'un DC Windows Server 2012 R2 ou plus récent."],
                               explanation=[{"command": "Get-ADDomain / Get-ADDomainController", "explanation": "Identifie le PDC actuel et les DC candidats."}])
        g, m = q(obj.details["group_dn"], "dn"), q(obj.distinguished_name or "", "dn")
        members = "@((Get-ADGroup -Server $Server -Identity $Group -Properties member).member)"
        body = f"""
$Group = {g}
$Member = {m}
$ADS.before = {members}
Add-ADGroupMember -Server $Server -Identity $Group -Members $Member
$ADS.after = {members}
$ADS.compliant = ($ADS.after -contains $Member)
"""
        rollback = f"""
$Group = {g}
$Member = {m}
Remove-ADGroupMember -Server $Server -Identity $Group -Members $Member -Confirm:$false
$ADS.after = {members}
$ADS.compliant = -not ($ADS.after -contains $Member)
"""
        verify = f"""
$Group = {g}
$Member = {m}
$ADS.after = {members}
$ADS.compliant = ($ADS.after -contains $Member)
"""
        prereq = ["Le titulaire doit se connecter uniquement en Kerberos (pas de NTLM, pas d'accès par adresse IP), sans délégation ni connexion hors ligne.",
                  "Tester d'abord avec un compte d'administration non critique ; garder un compte de secours hors du groupe.",
                  "La restriction s'applique à la prochaine ouverture de session (purger les tickets : klist purge).",
                  "Si le mot de passe n'a pas été changé depuis le passage au niveau fonctionnel 2008, le compte n'a pas de clé AES : "
                  "changer le mot de passe avant l'ajout."]
        title = f"Ajouter {obj.name} au groupe Protected Users"
        return RemediationStep(
            title=title, risk="medium", prerequisites=prereq,
            script=wrap("remediation", self.id, title, obj.details["group_dn"], body),
            rollback_script=wrap("rollback", self.id, "Rollback: " + title, obj.details["group_dn"], rollback),
            verification_script=wrap("verification", self.id, "Verify: " + title, obj.details["group_dn"], verify),
            explanation=[{"command": "Add-ADGroupMember -Identity <Protected Users> -Members <compte>",
                          "explanation": "Applique les protections d'identifiants de Protected Users au compte."},
                         {"command": "Remove-ADGroupMember (rollback)", "explanation": "Le retour arrière retire le compte du groupe."}],
            changes=[{"object": obj.details["group_dn"], "attribute": "member", "before": "(absent)", "after": obj.distinguished_name}])
