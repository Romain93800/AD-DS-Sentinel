"""B. Kerberos."""
from __future__ import annotations

from ...powershell.literals import q
from ...powershell.templates import wrap
from ..base import UAC, AnalysisContext, Check, CheckOutcome, RemediationStep, has_flag, sid_rid
from ..registry import register
from . import computer_obj, fmt_days, user_obj
from ._common import REF, manual_step, uac_step
from .accounts import USER_CMD

COMPUTER_CMD = ("Get-ADComputer -Filter * -Properties userAccountControl,operatingSystem,operatingSystemVersion,"
                "lastLogonTimestamp,servicePrincipalName,msDS-AllowedToDelegateTo,msDS-AllowedToActOnBehalfOfOtherIdentity")

ENC_DES = 0x1 | 0x2
ENC_RC4 = 0x4
ENC_AES = 0x8 | 0x10


def _principals(ctx: AnalysisContext, include_dcs: bool = False):
    """(kind, object) for enabled users and computers (DCs excluded unless asked)."""
    for u in ctx.snapshot.users:
        if u.enabled and sid_rid(u.sid) != 502:
            yield "user", u
    for c in ctx.snapshot.computers:
        if c.enabled and (include_dcs or c.dn.lower() not in ctx.dc_computer_dns):
            yield "computer", c


def _obj(kind, o, *a, **kw):
    return user_obj(o, *a, **kw) if kind == "user" else computer_obj(o, *a, **kw)


@register
class AsRepRoastable(Check):
    id = "ADS-KRB-001"
    title = "Comptes vulnérables à l'AS-REP Roasting"
    category = "kerberos"
    severity = "high"
    description = "Comptes activés pour lesquels la pré-authentification Kerberos est désactivée."
    technical_details = ("userAccountControl & 0x400000 (DONT_REQ_PREAUTH). N'importe qui peut demander un AS-REP chiffré avec la clé dérivée "
                         "du mot de passe et le casser hors ligne, sans aucun identifiant.")
    risk = "Récupération hors ligne du mot de passe des comptes concernés."
    business_risk = "Compromission de comptes sans authentification préalable de l'attaquant."
    detection = "enabled = vrai ET userAccountControl & 0x400000 ≠ 0. Criticité CRITIQUE si le compte est privilégié."
    recommendation = "Réactiver la pré-authentification. Si une application l'exige réellement, lui imposer un mot de passe de 30+ caractères."
    references = [REF["uac"]]
    requires = ("users", "privileged_groups")
    collection_commands = [USER_CMD]
    regression_risk = "Faible : seules d'anciennes implémentations Kerberos non-Windows nécessitent ce réglage."
    validation_procedure = "Le bit 0x400000 doit être à 0."

    def evaluate(self, ctx):
        objs = [user_obj(u, "userAccountControl", "DONT_REQ_PREAUTH=1", "DONT_REQ_PREAUTH=0",
                         privileged=ctx.is_privileged_user(u), password_age=fmt_days(ctx.days_since(u.pwd_last_set)))
                for u in ctx.snapshot.users if u.enabled and has_flag(u.uac, UAC.DONT_REQ_PREAUTH)]
        sev = "critical" if any(o.details["privileged"] for o in objs) else None
        return CheckOutcome("fail" if objs else "pass", objs, severity_override=sev)

    def remediation(self, obj, ctx):
        return uac_step(self.id, obj, param="DoesNotRequirePreAuth", value=False, flag=UAC.DONT_REQ_PREAUTH,
                        title=f"Réactiver la pré-authentification Kerberos de {obj.name}", risk="low",
                        prerequisites=["Vérifier qu'aucun client Kerberos ancien (UNIX/Java) n'utilise ce compte sans pré-authentification."],
                        why="Retire DONT_REQ_PREAUTH : le KDC exigera un horodatage chiffré avant de répondre.")


@register
class Kerberoastable(Check):
    id = "ADS-KRB-002"
    title = "Comptes utilisateurs exposés au Kerberoasting"
    category = "kerberos"
    severity = "medium"
    description = "Comptes utilisateurs (non gMSA) portant un SPN : tout utilisateur du domaine peut obtenir un ticket de service cassable hors ligne."
    technical_details = ("Le ticket de service est chiffré avec la clé du compte de service. Avec RC4 et un mot de passe humain, le cassage est rapide. "
                         "La criticité augmente si le compte est privilégié ou si son mot de passe est ancien.")
    risk = "Récupération du mot de passe du compte de service, souvent privilégié sur des serveurs."
    business_risk = "Mouvement latéral et compromission des applications portées par le compte."
    detection = "Utilisateur activé avec servicePrincipalName non vide (hors krbtgt). ÉLEVÉ si mot de passe > seuil, CRITIQUE si privilégié."
    recommendation = "Migrer vers des gMSA (mots de passe de 120 caractères gérés par AD). À défaut : mot de passe aléatoire de 25+ caractères et AES uniquement."
    references = [{"title": "Group Managed Service Accounts overview (Microsoft Learn)",
                   "url": "https://learn.microsoft.com/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/group-managed-service-accounts-overview"}]
    requires = ("users", "privileged_groups")
    collection_commands = [USER_CMD]
    regression_risk = "Moyen : le changement de mot de passe d'un compte de service doit être répercuté sur toutes les applications."
    validation_procedure = "Le compte n'a plus de SPN, ou il est remplacé par un gMSA, ou son pwdLastSet est récent et AES est activé."

    def evaluate(self, ctx):
        limit = ctx.settings["service_password_max_age_days"]
        objs, sev_rank = [], 0
        for u in ctx.snapshot.users:
            if not u.enabled or not u.spns or sid_rid(u.sid) == 502:
                continue
            age = ctx.days_since(u.pwd_last_set)
            priv = ctx.is_privileged_user(u)
            enc = u.supported_enc_types
            rc4 = enc is None or bool(enc & ENC_RC4) or not (enc & ENC_AES)
            rank = 2 if priv else (1 if (age is None or age > limit) else 0)
            sev_rank = max(sev_rank, rank)
            objs.append(user_obj(u, "servicePrincipalName", "; ".join(u.spns[:5]), "aucun SPN sur un compte utilisateur (gMSA)",
                                 spns=u.spns, privileged=priv, password_age=fmt_days(age), rc4_possible=rc4,
                                 supported_enc_types=enc))
        sev = {0: None, 1: "high", 2: "critical"}[sev_rank]
        return CheckOutcome("fail" if objs else "pass", objs, severity_override=sev, evidence={"password_age_threshold_days": limit})

    def remediation(self, obj, ctx):
        dn = q(obj.distinguished_name or "", "dn")
        body = f"""
$Identity = {dn}
# Étape 1 (recommandée) : remplacer ce compte par un gMSA, par exemple :
#   New-ADServiceAccount -Name <gmsa> -DNSHostName <fqdn> -PrincipalsAllowedToRetrieveManagedPassword <groupe-serveurs>
#   puis Install-ADServiceAccount sur chaque serveur et reconfiguration du service.
# Étape 2 (à défaut) : AES uniquement + mot de passe long aléatoire.
Get-ADUser -Server $Server -Identity $Identity -Properties servicePrincipalName, pwdLastSet, 'msDS-SupportedEncryptionTypes' |
    Select-Object SamAccountName, servicePrincipalName, pwdLastSet, 'msDS-SupportedEncryptionTypes'
Set-ADUser -Server $Server -Identity $Identity -KerberosEncryptionType AES128, AES256
$NewPassword = Read-Host -AsSecureString -Prompt 'Nouveau mot de passe aléatoire (25+ caractères)'
Set-ADAccountPassword -Server $Server -Identity $Identity -Reset -NewPassword $NewPassword
"""
        prereq = ["Inventorier les serveurs/applications utilisant ce compte (SPN : " + ", ".join(obj.details.get("spns", [])[:5]) + ").",
                  "Planifier une fenêtre de maintenance : le service devra être reconfiguré avec le nouveau mot de passe."]
        if obj.details.get("privileged"):
            prereq.insert(0, "Compte PRIVILÉGIÉ : retirer d'abord ses appartenances aux groupes Tier 0 (voir ADS-PRV-005).")
        return manual_step(self.id, f"Sécuriser le compte de service {obj.name}", obj.distinguished_name or obj.name, body,
                           risk="medium", prerequisites=prereq,
                           explanation=[{"command": "New-ADServiceAccount", "explanation": "Crée un gMSA dont le mot de passe est géré et renouvelé par AD."},
                                        {"command": "Set-ADUser -KerberosEncryptionType AES128,AES256", "explanation": "Interdit RC4 pour les tickets de ce service (cassage beaucoup plus lent)."},
                                        {"command": "Set-ADAccountPassword -Reset", "explanation": "Génère les clés AES et invalide les tickets déjà obtenus."}])


@register
class UnconstrainedDelegation(Check):
    id = "ADS-KRB-003"
    title = "Délégation Kerberos non contrainte"
    category = "kerberos"
    severity = "critical"
    description = "Comptes (hors contrôleurs de domaine) autorisés à la délégation non contrainte."
    technical_details = ("userAccountControl & 0x80000 (TRUSTED_FOR_DELEGATION). Le serveur reçoit et met en cache le TGT des utilisateurs qui s'y connectent. "
                         "Combiné à une coercition d'authentification (PrinterBug, PetitPotam), il permet d'obtenir le TGT d'un contrôleur de domaine.")
    risk = "Compromission du domaine depuis un seul serveur compromis."
    business_risk = "Perte totale de contrôle de l'annuaire."
    detection = "Compte activé, non DC, userAccountControl & 0x80000 ≠ 0."
    recommendation = "Supprimer la délégation non contrainte ; migrer vers la délégation contrainte ou basée sur les ressources (RBCD)."
    references = [REF["delegation"]]
    requires = ("users", "computers", "domain_controllers")
    collection_commands = [USER_CMD, COMPUTER_CMD]
    regression_risk = "Élevé : les applications reposant sur la délégation (double hop IIS/SQL) cesseront de fonctionner sans configuration alternative."
    validation_procedure = "Le bit 0x80000 doit être à 0."

    def evaluate(self, ctx):
        objs = [_obj(k, o, "userAccountControl", "TRUSTED_FOR_DELEGATION=1", "TRUSTED_FOR_DELEGATION=0", spns=o.spns[:5])
                for k, o in _principals(ctx) if has_flag(o.uac, UAC.TRUSTED_FOR_DELEGATION)]
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        return uac_step(self.id, obj, param="TrustedForDelegation", value=False, flag=UAC.TRUSTED_FOR_DELEGATION,
                        title=f"Supprimer la délégation non contrainte de {obj.name}", risk="high",
                        prerequisites=["Identifier les applications utilisant la délégation sur ce compte (journaux Kerberos 4769, documentation applicative).",
                                       "Configurer au préalable une délégation contrainte ou RBCD vers les seuls services nécessaires."],
                        why="Retire TRUSTED_FOR_DELEGATION : le KDC ne transmettra plus de TGT à ce compte.")


@register
class ProtocolTransition(Check):
    id = "ADS-KRB-004"
    title = "Délégation contrainte avec transition de protocole"
    category = "kerberos"
    severity = "high"
    description = "Comptes autorisés à s'authentifier pour le compte de n'importe quel utilisateur (S4U2Self + S4U2Proxy) vers les services listés."
    technical_details = ("userAccountControl & 0x1000000 (TRUSTED_TO_AUTH_FOR_DELEGATION). Le compte peut obtenir un ticket au nom de n'importe quel utilisateur "
                         "(y compris un administrateur) vers les services de msDS-AllowedToDelegateTo, sans que cet utilisateur se connecte.")
    risk = "Usurpation d'identité d'administrateurs vers les services cibles."
    business_risk = "Compromission des serveurs cibles de la délégation."
    detection = "Compte activé, non DC, userAccountControl & 0x1000000 ≠ 0."
    recommendation = "Retirer la transition de protocole si l'authentification Kerberos de bout en bout est possible ; sinon restreindre au strict minimum les services cibles."
    references = [REF["delegation"]]
    requires = ("users", "computers", "domain_controllers")
    collection_commands = [USER_CMD, COMPUTER_CMD]
    regression_risk = "Élevé pour les applications web authentifiant les utilisateurs autrement qu'en Kerberos (formulaire, certificat)."
    validation_procedure = "Le bit 0x1000000 doit être à 0."

    def evaluate(self, ctx):
        objs = [_obj(k, o, "userAccountControl", "TRUSTED_TO_AUTH_FOR_DELEGATION=1", "TRUSTED_TO_AUTH_FOR_DELEGATION=0",
                     allowed_to_delegate_to=o.allowed_to_delegate_to)
                for k, o in _principals(ctx) if has_flag(o.uac, UAC.TRUSTED_TO_AUTH_FOR_DELEGATION)]
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        return uac_step(self.id, obj, param="TrustedToAuthForDelegation", value=False, flag=UAC.TRUSTED_TO_AUTH_FOR_DELEGATION,
                        title=f"Supprimer la transition de protocole de {obj.name}", risk="high",
                        prerequisites=["Vérifier le mode d'authentification frontal de l'application (Kerberos de bout en bout requis ensuite)."],
                        why="Retire TRUSTED_TO_AUTH_FOR_DELEGATION : seule la délégation contrainte « Kerberos uniquement » subsiste.")


def _dc_names(ctx: AnalysisContext) -> set[str]:
    names = set()
    for dc in ctx.snapshot.domain_controllers:
        names.add(dc.name.lower())
        names.add(dc.hostname.lower())
    return names


@register
class DelegationToDC(Check):
    id = "ADS-KRB-005"
    title = "Délégation contrainte vers des services de contrôleurs de domaine"
    category = "kerberos"
    severity = "critical"
    description = "msDS-AllowedToDelegateTo d'un compte non DC référence un service (ldap, cifs, host...) d'un contrôleur de domaine."
    technical_details = "Un compte pouvant déléguer vers ldap/<DC> peut, au nom d'un administrateur, effectuer un DCSync ou modifier l'annuaire."
    risk = "Compromission directe du domaine depuis le compte délégant."
    business_risk = "Perte totale de contrôle de l'annuaire."
    detection = "Une valeur de msDS-AllowedToDelegateTo a pour hôte un contrôleur de domaine (nom court ou FQDN)."
    recommendation = "Supprimer les SPN de contrôleurs de domaine de la liste de délégation."
    references = [REF["delegation"]]
    requires = ("users", "computers", "domain_controllers")
    collection_commands = [USER_CMD, COMPUTER_CMD, "Get-ADDomainController -Filter *"]
    regression_risk = "Moyen : vérifier qu'aucune application légitime ne délègue vers un DC (rare et déconseillé)."
    validation_procedure = "La valeur SPN ne doit plus figurer dans msDS-AllowedToDelegateTo."

    def evaluate(self, ctx):
        dcs = _dc_names(ctx)
        objs = []
        for k, o in _principals(ctx):
            for spn in o.allowed_to_delegate_to:
                parts = spn.split("/")
                host = parts[1].split(":")[0].lower() if len(parts) > 1 else ""
                if host in dcs:
                    objs.append(_obj(k, o, "msDS-AllowedToDelegateTo", spn, "(retiré)", protocol_transition=has_flag(o.uac, UAC.TRUSTED_TO_AUTH_FOR_DELEGATION)))
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        dn = q(obj.distinguished_name or "", "dn")
        spn = q(str(obj.current_value), "spn")
        cap = "@((Get-ADObject -Server $Server -Identity $Identity -Properties 'msDS-AllowedToDelegateTo').'msDS-AllowedToDelegateTo')"
        body = f"""
$Identity = {dn}
$Spn = {spn}
$ADS.before = {cap}
Set-ADObject -Server $Server -Identity $Identity -Remove @{{ 'msDS-AllowedToDelegateTo' = $Spn }}
$ADS.after = {cap}
$ADS.compliant = -not ($ADS.after -contains $Spn)
"""
        rollback = f"""
$Identity = {dn}
$Spn = {spn}
Set-ADObject -Server $Server -Identity $Identity -Add @{{ 'msDS-AllowedToDelegateTo' = $Spn }}
$ADS.after = {cap}
$ADS.compliant = ($ADS.after -contains $Spn)
"""
        verify = f"""
$Identity = {dn}
$Spn = {spn}
$ADS.after = {cap}
$ADS.compliant = -not ($ADS.after -contains $Spn)
"""
        target = obj.distinguished_name or obj.name
        title = f"Retirer la délégation de {obj.name} vers {obj.current_value}"
        return RemediationStep(
            title=title, risk="medium",
            script=wrap("remediation", self.id, title, target, body),
            rollback_script=wrap("rollback", self.id, "Rollback: " + title, target, rollback),
            verification_script=wrap("verification", self.id, "Verify: " + title, target, verify),
            prerequisites=["Confirmer qu'aucune application n'a besoin de déléguer vers ce contrôleur de domaine."],
            explanation=[{"command": "Set-ADObject -Remove @{'msDS-AllowedToDelegateTo' = '<SPN>'}",
                          "explanation": "Retire uniquement ce SPN de la liste des services autorisés à la délégation."}],
            changes=[{"object": target, "attribute": "msDS-AllowedToDelegateTo", "before": obj.current_value, "after": "(retiré)"}])


@register
class RbcdOnSensitive(Check):
    id = "ADS-KRB-006"
    title = "Délégation basée sur les ressources (RBCD) sur un objet sensible"
    category = "kerberos"
    severity = "critical"
    description = "msDS-AllowedToActOnBehalfOfOtherIdentity est renseigné sur un contrôleur de domaine ou sur krbtgt."
    technical_details = "Les principaux listés peuvent obtenir, au nom de n'importe quel utilisateur, des tickets vers le DC (S4U2Proxy)."
    risk = "Compromission directe du domaine par les principaux autorisés."
    business_risk = "Perte totale de contrôle de l'annuaire."
    detection = "Attribut msDS-AllowedToActOnBehalfOfOtherIdentity non vide sur un objet ordinateur de DC ou sur le compte krbtgt."
    recommendation = "Vider l'attribut (aucun usage légitime connu sur ces objets)."
    references = [REF["delegation"]]
    requires = ("users", "computers", "domain_controllers")
    collection_commands = [COMPUTER_CMD]
    regression_risk = "Très faible."
    validation_procedure = "L'attribut doit être vide."

    def evaluate(self, ctx):
        objs = [computer_obj(c, "msDS-AllowedToActOnBehalfOfOtherIdentity", ", ".join(c.rbcd_principals), "(vide)",
                             principals=c.rbcd_principals)
                for c in ctx.snapshot.computers if c.dn.lower() in ctx.dc_computer_dns and c.rbcd_principals]
        objs += [user_obj(u, "msDS-AllowedToActOnBehalfOfOtherIdentity", ", ".join(u.rbcd_principals), "(vide)")
                 for u in ctx.snapshot.users if sid_rid(u.sid) == 502 and u.rbcd_principals]
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        dn = q(obj.distinguished_name or "", "dn")
        attr = "'msDS-AllowedToActOnBehalfOfOtherIdentity'"
        cap = (f"$sd = (Get-ADObject -Server $Server -Identity $Identity -Properties {attr}).{attr}\n"
               "if ($sd) { $sd.GetSecurityDescriptorSddlForm('All') } else { $null }")
        body = f"""
$Identity = {dn}
$ADS.before = & {{ {cap} }}
Set-ADObject -Server $Server -Identity $Identity -Clear {attr}
$ADS.after = & {{ {cap} }}
$ADS.compliant = ($null -eq $ADS.after)
"""
        rollback = f"""
$Identity = {dn}
if (-not $Before.before) {{ throw 'Aucun descripteur sauvegardé : retour arrière impossible.' }}
$sd = New-Object System.DirectoryServices.ActiveDirectorySecurity
$sd.SetSecurityDescriptorSddlForm([string]$Before.before)
Set-ADObject -Server $Server -Identity $Identity -Replace @{{ {attr} = [byte[]]$sd.GetSecurityDescriptorBinaryForm() }}
$ADS.after = & {{ {cap} }}
$ADS.compliant = $true
"""
        verify = f"""
$Identity = {dn}
$ADS.after = & {{ {cap} }}
$ADS.compliant = ($null -eq $ADS.after)
"""
        target = obj.distinguished_name or obj.name
        title = f"Supprimer la RBCD configurée sur {obj.name}"
        return RemediationStep(
            title=title, risk="low",
            script=wrap("remediation", self.id, title, target, body),
            rollback_script=wrap("rollback", self.id, "Rollback: " + title, target, rollback, needs_before_state=True),
            verification_script=wrap("verification", self.id, "Verify: " + title, target, verify),
            prerequisites=["Aucun prérequis fonctionnel connu ; le descripteur actuel est sauvegardé (SDDL) avant suppression."],
            explanation=[{"command": "Set-ADObject -Clear msDS-AllowedToActOnBehalfOfOtherIdentity",
                          "explanation": "Supprime la liste des principaux autorisés à déléguer vers cet objet."}],
            changes=[{"object": target, "attribute": "msDS-AllowedToActOnBehalfOfOtherIdentity", "before": obj.current_value, "after": "(vide)"}])


@register
class KrbtgtPasswordAge(Check):
    id = "ADS-KRB-007"
    title = "Mot de passe krbtgt ancien"
    category = "kerberos"
    severity = "medium"
    description = "Le mot de passe du compte krbtgt n'a pas été renouvelé depuis « krbtgt_max_age_days » jours."
    technical_details = "La clé krbtgt signe tous les TGT. Un attaquant l'ayant dérobée forge des Golden Tickets valides tant qu'elle n'est pas changée deux fois."
    risk = "Persistance indétectable via des Golden Tickets après une compromission passée."
    business_risk = "Impossible de garantir l'éviction d'un attaquant ayant compromis le domaine."
    detection = "pwdLastSet du compte krbtgt (RID 502) plus ancien que le seuil. ÉLEVÉ au-delà de 3 ans."
    recommendation = "Renouveler la clé deux fois, en respectant un délai supérieur à la durée de vie maximale des tickets (10 h par défaut) et la réplication complète."
    references = [REF["krbtgt"], {"title": "New-KrbtgtKeys.ps1 (Microsoft, GitHub)", "url": "https://github.com/microsoft/New-KrbtgtKeys.ps1"}]
    requires = ("users",)
    collection_commands = ["Get-ADUser krbtgt -Properties pwdLastSet"]
    regression_risk = "Moyen si la réplication est défaillante : vérifier repadmin /replsummary avant."
    validation_procedure = "pwdLastSet de krbtgt doit être récent, et les deux renouvellements espacés d'au moins 10 h."

    def evaluate(self, ctx):
        limit = ctx.settings["krbtgt_max_age_days"]
        objs, sev = [], None
        for u in ctx.snapshot.users:
            if sid_rid(u.sid) == 502 and u.sid.startswith(ctx.domain_sid):
                age = ctx.days_since(u.pwd_last_set)
                if age is None or age > limit:
                    objs.append(user_obj(u, "pwdLastSet", u.pwd_last_set or "jamais", f"< {limit} jours", password_age=fmt_days(age)))
                    if age is None or age > 3 * 365:
                        sev = "high"
        return CheckOutcome("fail" if objs else "pass", objs, severity_override=sev, evidence={"threshold_days": limit})

    def remediation(self, obj, ctx):
        body = """
# Procédure Microsoft : utiliser le script officiel New-KrbtgtKeys.ps1 (mode simulation puis réel)
#   https://github.com/microsoft/New-KrbtgtKeys.ps1
# 1. Vérifier la santé de la réplication :
repadmin /replsummary
# 2. Exécuter New-KrbtgtKeys.ps1 en mode 1 (informatif), puis 2 (simulation), puis 4 (réinitialisation réelle).
# 3. Attendre au moins la durée de vie maximale d'un TGT (10 h par défaut) + réplication complète.
# 4. Exécuter une seconde réinitialisation.
Get-ADUser -Server $Server -Identity krbtgt -Properties pwdLastSet | Select-Object Name, @{n='pwdLastSet';e={[DateTime]::FromFileTimeUtc($_.pwdLastSet)}}
"""
        return manual_step(self.id, "Renouveler la clé krbtgt (deux fois)", obj.distinguished_name or obj.name, body,
                           risk="medium", prerequisites=["Réplication AD saine sur tous les DC.", "Fenêtre de maintenance et communication aux équipes."],
                           explanation=[{"command": "New-KrbtgtKeys.ps1", "explanation": "Script Microsoft qui vérifie la réplication et réinitialise krbtgt en toute sécurité."},
                                        {"command": "repadmin /replsummary", "explanation": "Contrôle préalable de la réplication entre DC."}])


@register
class DesEnabled(Check):
    id = "ADS-KRB-008"
    title = "Chiffrement Kerberos DES autorisé"
    category = "kerberos"
    severity = "high"
    description = "Comptes configurés pour utiliser DES (USE_DES_KEY_ONLY ou bits DES dans msDS-SupportedEncryptionTypes)."
    technical_details = "DES (56 bits) est cassable en quelques heures. Il est désactivé par défaut depuis Windows 7/2008 R2 mais reste activable par compte."
    risk = "Déchiffrement de tickets Kerberos et usurpation."
    business_risk = "Affaiblissement global de l'authentification."
    detection = "userAccountControl & 0x200000 OU msDS-SupportedEncryptionTypes & 0x3."
    recommendation = "Retirer USE_DES_KEY_ONLY et les bits DES ; utiliser AES."
    requires = ("users", "computers")
    collection_commands = [USER_CMD, COMPUTER_CMD]
    regression_risk = "Faible : DES n'est plus pris en charge par les systèmes Windows supportés."
    validation_procedure = "Ni le bit 0x200000, ni les bits 0x1/0x2 de msDS-SupportedEncryptionTypes ne doivent être positionnés."

    def evaluate(self, ctx):
        objs = []
        for k, o in _principals(ctx, include_dcs=True):
            if has_flag(o.uac, UAC.USE_DES_KEY_ONLY):
                objs.append(_obj(k, o, "userAccountControl", "USE_DES_KEY_ONLY=1", "USE_DES_KEY_ONLY=0", fix="uac"))
            enc = getattr(o, "supported_enc_types", None)
            if enc is not None and enc & ENC_DES:
                objs.append(_obj(k, o, "msDS-SupportedEncryptionTypes", enc, enc & ~ENC_DES, fix="enctypes"))
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        if obj.details.get("fix") == "uac":
            return uac_step(self.id, obj, param="UseDESKeyOnly", value=False, flag=UAC.USE_DES_KEY_ONLY,
                            title=f"Retirer USE_DES_KEY_ONLY de {obj.name}", risk="low", prerequisites=[],
                            why="Retire l'obligation d'utiliser DES pour ce compte.")
        return enc_types_step(self.id, obj, int(obj.recommended_value), int(obj.current_value),
                              f"Retirer DES des types de chiffrement de {obj.name}")


def enc_types_step(check_id: str, obj, new: int, old: int, title: str) -> RemediationStep:
    dn = q(obj.distinguished_name or "", "dn")
    cap = "(Get-ADObject -Server $Server -Identity $Identity -Properties 'msDS-SupportedEncryptionTypes').'msDS-SupportedEncryptionTypes'"
    body = f"""
$Identity = {dn}
$ADS.before = {cap}
Set-ADObject -Server $Server -Identity $Identity -Replace @{{ 'msDS-SupportedEncryptionTypes' = {int(new)} }}
$ADS.after = {cap}
$ADS.compliant = ($ADS.after -eq {int(new)})
"""
    rollback = f"""
$Identity = {dn}
Set-ADObject -Server $Server -Identity $Identity -Replace @{{ 'msDS-SupportedEncryptionTypes' = {int(old)} }}
$ADS.after = {cap}
$ADS.compliant = $true
"""
    verify = f"""
$Identity = {dn}
$ADS.after = {cap}
$ADS.compliant = ($ADS.after -eq {int(new)})
"""
    target = obj.distinguished_name or obj.name
    return RemediationStep(
        title=title, risk="medium",
        script=wrap("remediation", check_id, title, target, body),
        rollback_script=wrap("rollback", check_id, "Rollback: " + title, target, rollback),
        verification_script=wrap("verification", check_id, "Verify: " + title, target, verify),
        prerequisites=["Les clés AES n'existent que si le mot de passe a été changé après le passage au niveau fonctionnel 2008 : "
                       "réinitialiser le mot de passe du compte si nécessaire.",
                       "Vérifier que les clients du service supportent AES."],
        explanation=[{"command": f"Set-ADObject -Replace @{{'msDS-SupportedEncryptionTypes' = {new}}}",
                      "explanation": f"Passe de 0x{old:X} à 0x{new:X} (0x8 = AES128, 0x10 = AES256, 0x4 = RC4, 0x1/0x2 = DES)."}],
        changes=[{"object": target, "attribute": "msDS-SupportedEncryptionTypes", "before": old, "after": new}])


@register
class Rc4OnlyServiceAccounts(Check):
    id = "ADS-KRB-009"
    title = "Comptes de service limités à RC4"
    category = "kerberos"
    severity = "medium"
    description = "Comptes utilisateurs avec SPN dont msDS-SupportedEncryptionTypes autorise RC4 mais pas AES."
    technical_details = "Les tickets de service sont alors chiffrés en RC4-HMAC (hash NT), ce qui accélère fortement le Kerberoasting."
    risk = "Cassage rapide des tickets de service."
    business_risk = "Compromission de comptes applicatifs."
    detection = "Utilisateur activé avec SPN ET msDS-SupportedEncryptionTypes défini ET (valeur & 0x18) = 0."
    recommendation = "Autoriser AES128/AES256 (0x18) puis renouveler le mot de passe pour générer les clés AES."
    requires = ("users",)
    collection_commands = [USER_CMD]
    regression_risk = "Moyen : certaines applications anciennes (keytab RC4) doivent être reconfigurées."
    validation_procedure = "msDS-SupportedEncryptionTypes doit valoir 0x18 (24)."

    def evaluate(self, ctx):
        objs = [user_obj(u, "msDS-SupportedEncryptionTypes", u.supported_enc_types, ENC_AES, spns=u.spns[:5])
                for u in ctx.snapshot.users
                if u.enabled and u.spns and u.supported_enc_types is not None
                and not (u.supported_enc_types & ENC_AES) and (u.supported_enc_types & ENC_RC4)]
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        return enc_types_step(self.id, obj, ENC_AES, int(obj.current_value), f"Activer AES pour {obj.name}")


@register
class DelegationToKrbtgt(DelegationToDC):
    id = "ADS-KRB-010"
    title = "Délégation contrainte vers le service krbtgt"
    severity = "critical"
    description = "msDS-AllowedToDelegateTo d'un compte référence le service krbtgt (SPN « krbtgt/... »)."
    technical_details = ("Déléguer vers krbtgt permet d'obtenir, au nom de n'importe quel utilisateur, un ticket pour le service de délivrance de tickets "
                         "lui-même, c'est-à-dire l'équivalent d'un TGT de cet utilisateur (y compris d'un administrateur du domaine). "
                         "La RBCD configurée sur le compte krbtgt est traitée par ADS-KRB-006.")
    risk = "Usurpation de n'importe quel compte du domaine par le compte délégant."
    business_risk = "Compromission totale et discrète du domaine (porte dérobée)."
    detection = "Valeur de msDS-AllowedToDelegateTo commençant par « krbtgt/ » sur un utilisateur, un ordinateur ou un compte de service géré."
    recommendation = "Supprimer immédiatement la valeur ; la présence de cette délégation est un indicateur de compromission à investiguer."
    collection_commands = [USER_CMD, COMPUTER_CMD, "Get-ADServiceAccount -Filter * -Properties msDS-AllowedToDelegateTo"]
    requires = ("users", "computers", "service_accounts")
    regression_risk = "Aucun usage légitime connu."

    def evaluate(self, ctx):
        from ..base import ObjectFinding
        objs = []
        for k, o in _principals(ctx, include_dcs=True):
            for spn in o.allowed_to_delegate_to:
                if spn.lower().startswith("krbtgt/"):
                    objs.append(_obj(k, o, "msDS-AllowedToDelegateTo", spn, "(retiré)"))
        for sa in ctx.snapshot.service_accounts:
            for spn in sa.allowed_to_delegate_to:
                if spn.lower().startswith("krbtgt/"):
                    objs.append(ObjectFinding(name=sa.name, object_type=sa.kind, distinguished_name=sa.dn, sid=sa.sid,
                                              attribute="msDS-AllowedToDelegateTo", current_value=spn, recommended_value="(retiré)"))
        return CheckOutcome("fail" if objs else "pass", objs)
