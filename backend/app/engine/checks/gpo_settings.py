"""D (suite). Contenu des stratégies de groupe : paramètres de sécurité (GptTmpl.inf) et modèles d'administration (Registry.pol).

Only GPOs that apply are evaluated: at least one enabled link and computer settings enabled.
Settings deployed by other means (Intune/MDM, local policy, scripts) are not visible to these checks:
the "missing setting" checks say so explicitly in their message.
"""
from __future__ import annotations

import re

from ...powershell.literals import comment_safe, q
from ..base import AnalysisContext, Check, CheckOutcome, ObjectFinding, RemediationStep
from ..gpo_parse import ParsedGpo, split_principals
from ..registry import register
from ._common import manual_step

GPO_FILES_CMD = r"Lecture SYSVOL : Policies\{GUID}\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf et Machine\Registry.pol"
GPO_REF = {"title": "Security policy settings reference (Microsoft Learn)",
           "url": "https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/security-policy-settings-reference"}
LSA = r"System\CurrentControlSet\Control\Lsa"

BROAD_WELL_KNOWN = {"S-1-1-0": "Everyone", "S-1-5-11": "Authenticated Users", "S-1-5-32-545": "BUILTIN\\Users",
                    "S-1-5-7": "Anonymous Logon", "S-1-5-32-546": "BUILTIN\\Guests"}
BROAD_RIDS = {513: "Domain Users", 514: "Domain Guests", 515: "Domain Computers"}
BROAD_NAMES = {"everyone", "tout le monde", "authenticated users", "utilisateurs authentifiés", "users", "utilisateurs",
               "domain users", "utilisateurs du domaine", "domain computers", "ordinateurs du domaine", "anonymous logon",
               "ouverture de session anonyme", "guests", "invités", "domain guests", "invités du domaine"}


def broad_label(ctx: AnalysisContext, principal: str) -> str | None:
    p = principal.strip()
    if p.upper().startswith("S-1-"):
        if p in BROAD_WELL_KNOWN:
            return BROAD_WELL_KNOWN[p]
        if ctx.domain_sid and p.startswith(ctx.domain_sid + "-"):
            try:
                return BROAD_RIDS.get(int(p.rsplit("-", 1)[1]))
            except ValueError:
                return None
        return None
    name = p.split("\\")[-1].lower()
    return p if name in BROAD_NAMES else None


def gpo_obj(g: ParsedGpo, attribute: str, current, recommended, **details) -> ObjectFinding:
    return ObjectFinding(name=g.name, object_type="gpo", distinguished_name=g.dn, attribute=attribute,
                         current_value=current, recommended_value=recommended,
                         details={"gpo_id": g.gpo_id, "links": g.links, **details})


class _GpoSettingsCheck(Check):
    category = "gpo"
    requires = ("gpos", "gpo_settings")
    collection_commands = [GPO_FILES_CMD, "Get-GPO -All (état et liaisons)"]
    references = [GPO_REF]
    gpmc_path: str = ""          # where to change the setting in GPMC
    regression_risk = "Variable selon le paramètre : tester sur une OU pilote avant généralisation."

    def active(self, ctx) -> list[ParsedGpo]:
        return [g for g in ctx.parsed_gpos if g.active]

    def outcome(self, ctx, objs, **ev) -> CheckOutcome:
        errors = {g.name: g.errors for g in ctx.parsed_gpos if g.errors}
        msg = f"{len(errors)} GPO illisible(s) : {', '.join(errors)}" if errors else None
        return CheckOutcome("fail" if objs else "pass", objs, message=msg,
                            evidence={"evaluated_gpos": [g.name for g in self.active(ctx)], "unreadable": errors, **ev})

    def remediation(self, obj, ctx):
        guid = q(str(obj.details["gpo_id"]), "guid")
        body = f"""
# GPO concernée : {comment_safe(obj.name)}
Get-GPOReport -Guid {guid} -ReportType Html -Path (Join-Path $env:TEMP 'ADS-GPO-report.html')
# Dans la console de gestion des stratégies de groupe, modifier cette GPO :
#   {comment_safe(self.gpmc_path)}
#   Paramètre « {comment_safe(str(obj.attribute))} » : valeur actuelle {comment_safe(str(obj.current_value))}, valeur cible {comment_safe(str(obj.recommended_value))}
# Puis : gpupdate /force sur une machine pilote et contrôle avec gpresult /h.
"""
        return manual_step(self.id, f"Corriger « {obj.attribute} » dans la GPO {obj.name}", obj.distinguished_name or obj.name, body,
                           risk="medium", modules=("GroupPolicy",),
                           prerequisites=["Identifier les OU auxquelles la GPO s'applique (liaisons) et prévenir leurs responsables.",
                                          "Sauvegarder la GPO (Backup-GPO) avant modification."],
                           explanation=[{"command": "Get-GPOReport -ReportType Html", "explanation": "Rapport de la GPO pour situer le paramètre avant modification."},
                                        {"command": "Console GPMC (procédure)", "explanation": "Les paramètres de sécurité d'une GPO se modifient dans GPMC ; AD Sentinel ne modifie pas les GPO."}])


# --------------------------------------------------------------------------- settings that must be present
class _MissingSettingCheck(_GpoSettingsCheck):
    """Pass when at least one applied GPO sets ``path`` to ``good``."""
    path: str
    good: object
    new_gpo_name: str = ""
    reg_key: str = ""
    reg_value: str = ""

    def evaluate(self, ctx):
        setters, bad = [], []
        for g in self.active(ctx):
            v = g.registry_value(self.path)
            if v is None:
                continue
            (setters if v == self.good else bad).append((g, v))
        objs = [gpo_obj(g, self.reg_value, v, self.good, setting=self.path) for g, v in bad]
        if not setters and not bad:
            objs.append(ObjectFinding(name=ctx.domain_name, object_type="domain", distinguished_name=ctx.domain.distinguished_name,
                                      attribute=self.reg_value, current_value="non défini par une GPO appliquée",
                                      recommended_value=self.good, details={"missing": True, "setting": self.path}))
        out = self.outcome(ctx, objs, compliant_gpos=[g.name for g, _ in setters])
        if out.status == "fail" and any(o.details.get("missing") for o in objs):
            out.message = ((out.message + " ; ") if out.message else "") + \
                "Aucune GPO appliquée ne définit ce paramètre (une configuration par Intune ou stratégie locale n'est pas visible)."
        return out

    def remediation(self, obj, ctx):
        if not obj.details.get("missing"):
            return super().remediation(obj, ctx)
        dom = q(ctx.domain.distinguished_name, "dn")
        name = q(self.new_gpo_name, "name")
        key = "'" + self.reg_key.replace("'", "''") + "'"
        body = f"""
$Gpo = New-GPO -Name {name}
Set-GPRegistryValue -Guid $Gpo.Id -Key {key} -ValueName '{self.reg_value}' -Type DWord -Value {int(self.good)}
# Lier d'abord à une OU pilote, puis au domaine une fois validé :
New-GPLink -Guid $Gpo.Id -Target {dom} -LinkEnabled No
"""
        return manual_step(self.id, f"Déployer le paramètre {self.reg_value} par GPO", ctx.domain_name, body, risk="medium",
                           modules=("GroupPolicy",),
                           prerequisites=["Valider l'impact sur une OU pilote avant d'activer la liaison au niveau du domaine."],
                           explanation=[{"command": "New-GPO / Set-GPRegistryValue", "explanation": "Crée une GPO dédiée portant uniquement ce paramètre."},
                                        {"command": "New-GPLink -LinkEnabled No", "explanation": "Crée la liaison désactivée : l'activation reste une décision explicite."}])


@register
class LlmnrNotDisabled(_MissingSettingCheck):
    id = "ADS-GPO-006"
    title = "LLMNR n'est pas désactivé par GPO"
    severity = "medium"
    path = r"Software\Policies\Microsoft\Windows NT\DNSClient\EnableMulticast"
    reg_key = r"HKLM\Software\Policies\Microsoft\Windows NT\DNSClient"
    reg_value = "EnableMulticast"
    good = 0
    new_gpo_name = "AD Sentinel - Désactiver LLMNR"
    gpmc_path = "Configuration ordinateur > Modèles d'administration > Réseau > Client DNS > Désactiver la résolution de noms multidiffusion"
    description = "Aucune GPO appliquée ne désactive la résolution de noms multidiffusion LLMNR (ou une GPO l'active explicitement)."
    technical_details = (r"HKLM\Software\Policies\Microsoft\Windows NT\DNSClient\EnableMulticast = 0. Sans ce réglage, un poste qui ne résout pas "
                         "un nom en DNS interroge le réseau local en multidiffusion : n'importe quelle machine peut répondre.")
    risk = "Empoisonnement LLMNR (Responder) : capture de hash NTLMv2 crackables ou relais NTLM depuis le réseau local."
    business_risk = "Vol d'identifiants depuis n'importe quelle prise réseau interne."
    detection = "Aucune GPO active ne définit EnableMulticast = 0, ou une GPO active le positionne à une autre valeur."
    recommendation = "Déployer « Désactiver la résolution de noms multidiffusion = Activé » sur tous les ordinateurs (désactiver aussi NetBIOS sur TCP/IP)."
    regression_risk = "Faible dans un réseau doté d'un DNS fonctionnel."
    validation_procedure = "gpresult sur un poste : EnableMulticast = 0."


@register
class PowerShellLoggingDisabled(_MissingSettingCheck):
    id = "ADS-GPO-007"
    title = "Journalisation des blocs de script PowerShell non activée par GPO"
    severity = "medium"
    path = r"Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging\EnableScriptBlockLogging"
    reg_key = r"HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
    reg_value = "EnableScriptBlockLogging"
    good = 1
    new_gpo_name = "AD Sentinel - Journalisation PowerShell"
    gpmc_path = ("Configuration ordinateur > Modèles d'administration > Composants Windows > Windows PowerShell > "
                 "Activer la journalisation de blocs de scripts PowerShell")
    description = "Aucune GPO appliquée n'active la journalisation des blocs de script PowerShell (événement 4104)."
    technical_details = (r"HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging\EnableScriptBlockLogging = 1 : "
                         "le contenu des scripts exécutés (y compris désobfusqués) est journalisé (Microsoft-Windows-PowerShell/Operational, 4104).")
    risk = "Les attaques reposant sur PowerShell (la majorité des outils post-exploitation) ne laissent pas de trace exploitable."
    business_risk = "Détection et investigation d'incident fortement dégradées."
    detection = "Aucune GPO active ne définit EnableScriptBlockLogging = 1."
    recommendation = "Activer la journalisation des blocs de script et transmettre les journaux au SIEM."
    regression_risk = "Faible : volume de journaux accru."
    validation_procedure = "Événements 4104 présents après exécution d'un script."


# --------------------------------------------------------------------------- weakening registry security options
class _RegistryOptionCheck(_GpoSettingsCheck):
    """An applied GPO sets ``path`` to a value matching ``is_bad``."""
    path: str
    attribute_name: str
    recommended: object

    def is_bad(self, v) -> bool:  # pragma: no cover - abstract
        raise NotImplementedError

    def evaluate(self, ctx):
        objs = []
        for g in self.active(ctx):
            v = g.registry_value(self.path)
            if v is not None and self.is_bad(v):
                objs.append(gpo_obj(g, self.attribute_name, v, self.recommended, setting=self.path))
        return self.outcome(ctx, objs)


@register
class GpoLmHash(_RegistryOptionCheck):
    id = "ADS-GPO-008"
    title = "GPO autorisant le stockage des hashs LM"
    severity = "high"
    path = LSA + r"\NoLMHash"
    attribute_name = "NoLMHash"
    recommended = 1
    gpmc_path = ("Configuration ordinateur > Paramètres Windows > Paramètres de sécurité > Stratégies locales > Options de sécurité > "
                 "Sécurité réseau : ne pas stocker de valeurs de hachage de niveau LAN Manager lors du prochain changement de mot de passe")
    description = "Une GPO appliquée positionne NoLMHash = 0 : les hashs LM des mots de passe sont à nouveau stockés."
    technical_details = r"MACHINE\System\CurrentControlSet\Control\Lsa\NoLMHash = 0 dans GptTmpl.inf. Le hash LM se casse en quelques secondes."
    risk = "Récupération quasi immédiate des mots de passe à partir de la base SAM/NTDS."
    business_risk = "Compromission massive des comptes en cas d'accès à la base."
    detection = "GPO active avec NoLMHash = 0."
    recommendation = "Positionner le paramètre sur « Activé » (NoLMHash = 1), puis faire changer les mots de passe concernés."
    validation_procedure = "NoLMHash = 1 dans la GPO."

    def is_bad(self, v):
        return v == 0


@register
class GpoNtlmV1(_RegistryOptionCheck):
    id = "ADS-GPO-010"
    title = "GPO autorisant l'authentification LM / NTLMv1"
    severity = "high"
    path = LSA + r"\LmCompatibilityLevel"
    attribute_name = "LmCompatibilityLevel"
    recommended = 5
    gpmc_path = ("Configuration ordinateur > Paramètres Windows > Paramètres de sécurité > Stratégies locales > Options de sécurité > "
                 "Sécurité réseau : niveau d'authentification LAN Manager")
    description = "Une GPO appliquée fixe LmCompatibilityLevel en dessous de 3 : les machines visées envoient des réponses LM/NTLMv1."
    technical_details = ("LmCompatibilityLevel : 0-2 = envoi de réponses LM/NTLMv1, 3 = NTLMv2 uniquement, 5 = NTLMv2 uniquement et refus LM/NTLM. "
                         "Une réponse NTLMv1 permet de retrouver le hash NT du compte (attaque par table/craquage DES).")
    risk = "Capture puis cassage des réponses NTLMv1 pour obtenir le hash NT des comptes (dont des comptes machine)."
    business_risk = "Vol d'identifiants réutilisables (pass-the-hash)."
    detection = "GPO active avec LmCompatibilityLevel < 3."
    recommendation = "Fixer « Envoyer uniquement une réponse NTLMv2. Refuser LM et NTLM » (5) après audit des usages NTLMv1 (événement 4624, champ Package)."
    regression_risk = "Moyen : équipements anciens ne supportant que NTLMv1."
    validation_procedure = "LmCompatibilityLevel ≥ 3 (idéalement 5) dans la GPO."

    def is_bad(self, v):
        return isinstance(v, int) and v < 3


@register
class GpoLdapClientSigning(_RegistryOptionCheck):
    id = "ADS-GPO-015"
    title = "GPO désactivant la signature LDAP côté client"
    severity = "medium"
    path = r"System\CurrentControlSet\Services\LDAP\LDAPClientIntegrity"
    attribute_name = "LDAPClientIntegrity"
    recommended = 1
    gpmc_path = ("Configuration ordinateur > Paramètres Windows > Paramètres de sécurité > Stratégies locales > Options de sécurité > "
                 "Sécurité réseau : conditions requises pour la signature de client LDAP")
    description = "Une GPO appliquée positionne LDAPClientIntegrity = 0 (« Aucune ») : les clients ne signent plus leurs requêtes LDAP."
    technical_details = "LDAPClientIntegrity : 0 = aucune, 1 = négocier (défaut), 2 = exiger."
    risk = "Requêtes LDAP non signées interceptables et modifiables (relais, altération)."
    business_risk = "Atteinte à l'intégrité des échanges avec l'annuaire."
    detection = "GPO active avec LDAPClientIntegrity = 0."
    recommendation = "Positionner « Négocier la signature » (1) ou « Exiger la signature » (2)."
    validation_procedure = "LDAPClientIntegrity ≥ 1 dans la GPO."

    def is_bad(self, v):
        return v == 0


@register
class GpoBlankPasswords(_RegistryOptionCheck):
    id = "ADS-GPO-016"
    title = "GPO autorisant l'usage réseau des comptes locaux sans mot de passe"
    severity = "medium"
    path = LSA + r"\LimitBlankPasswordUse"
    attribute_name = "LimitBlankPasswordUse"
    recommended = 1
    gpmc_path = ("Configuration ordinateur > Paramètres Windows > Paramètres de sécurité > Stratégies locales > Options de sécurité > "
                 "Comptes : restreindre l'utilisation de mots de passe vides par le compte local à l'ouverture de session console")
    description = "Une GPO appliquée positionne LimitBlankPasswordUse = 0 : un compte local à mot de passe vide peut se connecter à distance."
    technical_details = "LimitBlankPasswordUse = 1 (défaut) cantonne les comptes à mot de passe vide à la console locale."
    risk = "Accès réseau (SMB, RDP) aux machines via un compte local sans mot de passe."
    business_risk = "Compromission de postes et serveurs sans effort."
    detection = "GPO active avec LimitBlankPasswordUse = 0."
    recommendation = "Rétablir « Activé » (1)."
    validation_procedure = "LimitBlankPasswordUse = 1 dans la GPO."

    def is_bad(self, v):
        return v == 0


@register
class GpoAnonymousAccess(_GpoSettingsCheck):
    id = "ADS-GPO-014"
    title = "GPO ouvrant l'accès anonyme"
    severity = "medium"
    gpmc_path = "Configuration ordinateur > Paramètres Windows > Paramètres de sécurité > Stratégies locales > Options de sécurité > Accès réseau"
    description = "Une GPO appliquée affaiblit les restrictions d'accès anonyme (énumération SAM, canaux nommés, traduction de noms)."
    technical_details = ("Valeurs contrôlées : RestrictAnonymousSAM = 0, EveryoneIncludesAnonymous = 1, RestrictNullSessAccess = 0 "
                         "([Registry Values]) et LSAAnonymousNameLookup = 1 ([System Access]).")
    risk = "Énumération anonyme des comptes, des partages et des SID sur les machines visées."
    business_risk = "Reconnaissance sans identifiant."
    detection = "GPO active définissant au moins une des valeurs listées."
    recommendation = "Rétablir les valeurs sûres : RestrictAnonymousSAM = 1, EveryoneIncludesAnonymous = 0, RestrictNullSessAccess = 1, traduction de noms anonyme désactivée."
    regression_risk = "Faible."
    validation_procedure = "Plus aucune des valeurs dangereuses dans la GPO."
    BAD = ((LSA + r"\RestrictAnonymousSAM", "RestrictAnonymousSAM", 0, 1),
           (LSA + r"\EveryoneIncludesAnonymous", "EveryoneIncludesAnonymous", 1, 0),
           (r"System\CurrentControlSet\Services\LanManServer\Parameters\RestrictNullSessAccess", "RestrictNullSessAccess", 0, 1))

    def evaluate(self, ctx):
        objs = []
        for g in self.active(ctx):
            for path, name, bad, good in self.BAD:
                if g.registry_value(path) == bad:
                    objs.append(gpo_obj(g, name, bad, good, setting=path))
            if (g.inf_get("System Access", "LSAAnonymousNameLookup") or "").strip() == "1":
                objs.append(gpo_obj(g, "LSAAnonymousNameLookup", 1, 0, setting="[System Access] LSAAnonymousNameLookup"))
        return self.outcome(ctx, objs)


@register
class GpoReversiblePassword(_GpoSettingsCheck):
    id = "ADS-GPO-009"
    title = "GPO activant le chiffrement réversible des mots de passe"
    severity = "high"
    gpmc_path = ("Configuration ordinateur > Paramètres Windows > Paramètres de sécurité > Stratégies de comptes > Stratégie de mot de passe > "
                 "Enregistrer les mots de passe en utilisant un chiffrement réversible")
    description = "Une GPO appliquée définit ClearTextPassword = 1 (chiffrement réversible des mots de passe)."
    technical_details = ("[System Access] ClearTextPassword = 1. Liée au domaine, elle s'applique à tous les comptes ; liée à une OU, "
                         "elle s'applique aux comptes locaux des machines visées.")
    risk = "Mots de passe récupérables en clair à partir de la base de comptes."
    business_risk = "Compromission massive des identifiants."
    detection = "GPO active avec ClearTextPassword = 1."
    recommendation = "Positionner le paramètre sur « Désactivé » puis faire changer les mots de passe."
    validation_procedure = "ClearTextPassword = 0 ou absent."

    def evaluate(self, ctx):
        objs = [gpo_obj(g, "ClearTextPassword", 1, 0, setting="[System Access] ClearTextPassword")
                for g in self.active(ctx) if (g.inf_get("System Access", "ClearTextPassword") or "").strip() == "1"]
        return self.outcome(ctx, objs)


# --------------------------------------------------------------------------- user rights / local groups
DANGEROUS_PRIVILEGES = {
    "SeDebugPrivilege": "Déboguer des programmes",
    "SeBackupPrivilege": "Sauvegarder des fichiers et des répertoires",
    "SeRestorePrivilege": "Restaurer des fichiers et des répertoires",
    "SeTakeOwnershipPrivilege": "Prendre possession de fichiers ou d'autres objets",
    "SeLoadDriverPrivilege": "Charger et décharger les pilotes de périphériques",
    "SeTcbPrivilege": "Agir en tant que partie du système d'exploitation",
    "SeCreateTokenPrivilege": "Créer un objet-jeton",
    "SeAssignPrimaryTokenPrivilege": "Remplacer un jeton de niveau processus",
    "SeImpersonatePrivilege": "Emprunter l'identité d'un client après l'authentification",
    "SeSecurityPrivilege": "Gérer le journal d'audit et de sécurité",
    "SeManageVolumePrivilege": "Effectuer les tâches de maintenance de volume",
    "SeTrustedCredManAccessPrivilege": "Accéder au gestionnaire d'informations d'identification en tant qu'appelant approuvé",
    "SeEnableDelegationPrivilege": "Permettre à l'ordinateur et aux utilisateurs d'être approuvés pour la délégation",
    "SeSyncAgentPrivilege": "Synchroniser les données du service d'annuaire",
    "SeRelabelPrivilege": "Modifier l'étiquette d'un objet",
}
DC_LOGON_RIGHTS = {"SeInteractiveLogonRight": "Permettre l'ouverture d'une session locale",
                   "SeRemoteInteractiveLogonRight": "Autoriser l'ouverture de session par les services Bureau à distance"}


@register
class GpoDangerousPrivileges(_GpoSettingsCheck):
    id = "ADS-GPO-011"
    title = "Privilèges sensibles accordés à des groupes larges par GPO"
    severity = "high"
    gpmc_path = "Configuration ordinateur > Paramètres Windows > Paramètres de sécurité > Stratégies locales > Attribution des droits utilisateur"
    description = "Une GPO appliquée accorde un privilège permettant de devenir SYSTEM (débogage, sauvegarde, pilotes, jetons...) à Everyone, Utilisateurs authentifiés, Domain Users..."
    technical_details = ("[Privilege Rights] de GptTmpl.inf. Ces privilèges donnent un contrôle total de la machine (lecture de la mémoire LSASS, "
                         "lecture de la base SAM/NTDS, chargement de pilote, emprunt de jeton) à tout utilisateur visé.")
    risk = "Élévation de privilèges locale immédiate pour tout utilisateur, vol d'identifiants en mémoire ; sur un DC, compromission du domaine."
    business_risk = "Compromission des machines visées, voire du domaine."
    detection = "GPO active attribuant un privilège de la liste à Everyone, Authenticated Users, Users, Anonymous, Guests, Domain Users/Computers/Guests."
    recommendation = "Retirer les groupes larges de ces droits ; ne les accorder qu'aux comptes de service qui en ont besoin."
    regression_risk = "Moyen : vérifier les applications ou comptes de service reposant sur ce droit."
    validation_procedure = "Plus aucun groupe large dans les droits listés."

    def evaluate(self, ctx):
        objs = []
        for g in self.active(ctx):
            for priv, value in g.inf_values("Privilege Rights"):
                if priv in DANGEROUS_PRIVILEGES:
                    broad = [b for p in split_principals(value) if (b := broad_label(ctx, p))]
                    if broad:
                        objs.append(gpo_obj(g, f"{DANGEROUS_PRIVILEGES[priv]} ({priv})", ", ".join(broad), "administrateurs / comptes de service dédiés",
                                            privilege=priv, raw=value))
        return self.outcome(ctx, objs)


@register
class GpoDcLogonEveryone(_GpoSettingsCheck):
    id = "ADS-GPO-012"
    title = "Ouverture de session sur les contrôleurs de domaine accordée à des groupes larges"
    severity = "high"
    gpmc_path = "Configuration ordinateur > Paramètres Windows > Paramètres de sécurité > Stratégies locales > Attribution des droits utilisateur"
    description = "Une GPO appliquée aux contrôleurs de domaine autorise l'ouverture de session locale ou RDP à un groupe large."
    technical_details = ("SeInteractiveLogonRight / SeRemoteInteractiveLogonRight dans une GPO liée au domaine ou à l'OU Domain Controllers. "
                         "Une session sur un DC donne accès à la mémoire et aux fichiers du serveur le plus sensible.")
    risk = "Tout utilisateur peut ouvrir une session sur un DC : exploitation locale, vol d'identifiants d'administrateurs."
    business_risk = "Compromission du domaine."
    detection = "GPO active liée à la racine du domaine ou à OU=Domain Controllers accordant ces droits à un groupe large."
    recommendation = "Restreindre ces droits aux administrateurs du domaine (et aux opérateurs explicitement justifiés)."
    regression_risk = "Faible."
    validation_procedure = "Plus aucun groupe large dans ces droits pour les GPO des DC."

    def evaluate(self, ctx):
        dc_targets = {ctx.dc_ou_dn, (ctx.domain.distinguished_name or "").lower()}
        objs = []
        for g in self.active(ctx):
            if not any(t.lower() in dc_targets for t in g.links):
                continue
            for right, value in g.inf_values("Privilege Rights"):
                if right in DC_LOGON_RIGHTS:
                    broad = [b for p in split_principals(value) if (b := broad_label(ctx, p))]
                    if broad:
                        objs.append(gpo_obj(g, f"{DC_LOGON_RIGHTS[right]} ({right})", ", ".join(broad), "Administrators / Domain Admins",
                                            privilege=right, raw=value))
        return self.outcome(ctx, objs)


LOCAL_GROUPS = {"S-1-5-32-544": "Administrateurs", "S-1-5-32-555": "Utilisateurs du Bureau à distance",
                "S-1-5-32-551": "Opérateurs de sauvegarde", "S-1-5-32-580": "Utilisateurs de gestion à distance",
                "S-1-5-32-578": "Administrateurs Hyper-V", "S-1-5-32-547": "Utilisateurs avec pouvoir"}


@register
class GpoLocalGroupMembership(_GpoSettingsCheck):
    id = "ADS-GPO-013"
    title = "Groupes locaux sensibles alimentés par des groupes larges (GPO)"
    severity = "high"
    gpmc_path = "Configuration ordinateur > Paramètres Windows > Paramètres de sécurité > Groupes restreints"
    description = "Une GPO appliquée (groupes restreints) ajoute Everyone, Utilisateurs authentifiés, Domain Users... à un groupe local sensible (Administrateurs, Bureau à distance...)."
    technical_details = "[Group Membership] de GptTmpl.inf : lignes « *S-1-5-32-544__Members = ... »."
    risk = "Tout utilisateur du domaine devient administrateur local (ou obtient l'accès RDP) sur les machines visées."
    business_risk = "Compromission en masse des postes et serveurs, mouvements latéraux."
    detection = "Groupe restreint visant un groupe local de la liste avec un membre large."
    recommendation = "Remplacer le groupe large par un groupe d'administration dédié (tiering), géré par LAPS pour le compte local."
    regression_risk = "Moyen : utilisateurs perdant des droits d'administration locaux."
    validation_procedure = "Plus aucun groupe large parmi les membres définis."

    def evaluate(self, ctx):
        objs = []
        for g in self.active(ctx):
            for key, value in g.inf_values("Group Membership"):
                m = re.match(r"^\*?(S-1-[0-9-]+)__Members$", key.strip(), re.I)
                if not m or m.group(1) not in LOCAL_GROUPS:
                    continue
                broad = [b for p in split_principals(value) if (b := broad_label(ctx, p))]
                if broad:
                    objs.append(gpo_obj(g, f"membres du groupe local {LOCAL_GROUPS[m.group(1)]}", ", ".join(broad),
                                        "groupe d'administration dédié", local_group=m.group(1), raw=value))
        return self.outcome(ctx, objs)


# --------------------------------------------------------------------------- administrative templates (Registry.pol)
@register
class GpoHardenedPathsWeakened(_GpoSettingsCheck):
    id = "ADS-GPO-017"
    title = "Chemins UNC durcis (SYSVOL / NETLOGON) affaiblis par GPO"
    severity = "medium"
    gpmc_path = "Configuration ordinateur > Modèles d'administration > Réseau > Fournisseur réseau > Chemins UNC renforcés"
    description = "Une GPO appliquée désactive l'authentification mutuelle ou l'intégrité pour \\\\*\\SYSVOL ou \\\\*\\NETLOGON."
    technical_details = (r"HKLM\Software\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths : depuis MS15-011, les clients exigent "
                         "RequireMutualAuthentication=1 et RequireIntegrity=1 vers SYSVOL/NETLOGON. Une valeur à 0 réouvre l'attaque.")
    risk = "Usurpation du partage SYSVOL : injection de GPO ou de scripts malveillants exécutés en SYSTEM (MS15-011 / JASBUG)."
    business_risk = "Exécution de code sur les machines du domaine."
    detection = "Valeur HardenedPaths visant SYSVOL ou NETLOGON contenant RequireMutualAuthentication=0 ou RequireIntegrity=0."
    recommendation = "Rétablir RequireMutualAuthentication=1, RequireIntegrity=1 pour \\\\*\\SYSVOL et \\\\*\\NETLOGON."
    validation_procedure = "Les valeurs HardenedPaths de SYSVOL/NETLOGON exigent les deux protections."
    KEY = r"Software\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths"

    def evaluate(self, ctx):
        objs = []
        for g in self.active(ctx):
            for e in g.pol_values_under(self.KEY):
                if re.search(r"sysvol|netlogon", e.value, re.I) and isinstance(e.data, str) and \
                        re.search(r"(RequireMutualAuthentication|RequireIntegrity)\s*=\s*0", e.data, re.I):
                    objs.append(gpo_obj(g, f"HardenedPaths {e.value}", e.data, "RequireMutualAuthentication=1, RequireIntegrity=1", path=e.value))
        return self.outcome(ctx, objs)


@register
class GpoWsusHttp(_GpoSettingsCheck):
    id = "ADS-GPO-018"
    title = "WSUS configuré en HTTP"
    severity = "medium"
    gpmc_path = "Configuration ordinateur > Modèles d'administration > Composants Windows > Windows Update > Spécifier l'emplacement intranet du service de mise à jour Microsoft"
    description = "Une GPO appliquée désigne un serveur WSUS en http:// (sans TLS)."
    technical_details = (r"HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\WUServer / WUStatusServer commençant par http://. "
                         "Les métadonnées de mise à jour circulent sans protection : un attaquant en position d'interception peut "
                         "faire installer un binaire signé Microsoft détourné (ex. PsExec) avec les droits SYSTEM.")
    risk = "Exécution de code en SYSTEM sur les postes et serveurs par interception du flux WSUS (WSUSpect)."
    business_risk = "Compromission en masse des machines du domaine."
    detection = "WUServer ou WUStatusServer en http:// dans une GPO active."
    recommendation = "Configurer WSUS en HTTPS (certificat sur le serveur WSUS) et mettre à jour l'URL dans la GPO."
    regression_risk = "Moyen : nécessite un certificat de confiance sur le serveur WSUS."
    validation_procedure = "WUServer commence par https://."
    KEY = r"Software\Policies\Microsoft\Windows\WindowsUpdate"

    def evaluate(self, ctx):
        objs = []
        for g in self.active(ctx):
            for e in g.pol_values_under(self.KEY):
                if e.value.lower() in ("wuserver", "wustatusserver") and isinstance(e.data, str) and e.data.lower().startswith("http://"):
                    objs.append(gpo_obj(g, e.value, e.data, "https://...", setting=f"{self.KEY}\\{e.value}"))
        return self.outcome(ctx, objs)


# --------------------------------------------------------------------------- tiering / scripts
DENY_RIGHTS = ("SeDenyInteractiveLogonRight", "SeDenyRemoteInteractiveLogonRight", "SeDenyNetworkLogonRight", "SeDenyBatchLogonRight",
               "SeDenyServiceLogonRight")
ADMIN_NAMES = {"domain admins", "admins du domaine", "enterprise admins", "administrateurs de l'entreprise"}


@register
class GpoAdminLogonNotRestricted(_GpoSettingsCheck):
    id = "ADS-GPO-019"
    title = "Aucune GPO n'interdit aux administrateurs du domaine l'ouverture de session sur les postes et serveurs"
    severity = "medium"
    gpmc_path = ("Configuration ordinateur > Paramètres Windows > Paramètres de sécurité > Stratégies locales > Attribution des droits utilisateur > "
                 "Interdire l'ouverture de session locale / par les services Bureau à distance / l'accès réseau")
    description = ("Aucune GPO appliquée ne refuse l'ouverture de session de Domain Admins ou Enterprise Admins sur des machines "
                   "(modèle d'administration en niveaux).")
    technical_details = ("Un administrateur du domaine qui ouvre une session sur un poste ou un serveur y laisse des identifiants réutilisables "
                         "(mémoire LSASS, tickets). Les droits « Interdire l'ouverture de session » appliqués aux OU des postes et serveurs "
                         "empêchent cette exposition (tiering).")
    risk = "Vol des identifiants d'administrateurs du domaine sur une machine compromise moins protégée."
    business_risk = "Compromission du domaine à partir d'un simple poste."
    detection = "Aucune GPO active ne place Domain Admins ou Enterprise Admins dans un droit SeDeny*LogonRight."
    recommendation = ("Créer une GPO liée aux OU des postes et des serveurs (pas à l'OU Domain Controllers) refusant l'ouverture de session "
                      "locale, RDP, réseau, batch et service à Domain Admins et Enterprise Admins ; conserver un compte de secours documenté.")
    references = [GPO_REF, {"title": "Securing privileged access - enterprise access model (Microsoft Learn)",
                            "url": "https://learn.microsoft.com/security/privileged-access-workstations/privileged-access-access-model"}]
    regression_risk = "Moyen : les administrateurs du domaine ne pourront plus se connecter aux machines visées (utiliser des comptes de niveau adapté)."
    validation_procedure = "gpresult sur un poste : Domain Admins figure dans les droits de refus d'ouverture de session."

    def evaluate(self, ctx):
        admin_sids = {f"{ctx.domain_sid}-512"}
        ea = ctx.groups_by_key.get("enterprise_admins")
        if ea:
            admin_sids.add(ea.sid)
        restricting = []
        for g in self.active(ctx):
            for right, value in g.inf_values("Privilege Rights"):
                if right in DENY_RIGHTS and any(p in admin_sids or p.split("\\")[-1].lower() in ADMIN_NAMES for p in split_principals(value)):
                    restricting.append(g.name)
                    break
        if restricting:
            return self.outcome(ctx, [], restricting_gpos=restricting)
        obj = ObjectFinding(name=ctx.domain_name, object_type="domain", distinguished_name=ctx.domain.distinguished_name,
                            attribute="SeDeny*LogonRight (Domain Admins)", current_value="aucune GPO appliquée",
                            recommended_value="GPO de refus liée aux OU des postes et serveurs", details={"missing": True})
        return self.outcome(ctx, [obj])

    def remediation(self, obj, ctx):
        body = f"""
# 1. Créer une GPO dédiée, liée aux OU des postes de travail et des serveurs (JAMAIS à l'OU Domain Controllers) :
#    {comment_safe(self.gpmc_path)}
#    Ajouter « Domain Admins » et « Enterprise Admins » aux droits : Interdire l'ouverture de session locale, par les services Bureau à distance,
#    l'accès à cet ordinateur à partir du réseau, en tant que tâche, en tant que service.
# 2. Tester sur une OU pilote ; documenter un compte de secours.
Get-ADOrganizationalUnit -Filter * | Select-Object Name, DistinguishedName
"""
        return manual_step(self.id, "Restreindre l'ouverture de session des administrateurs du domaine", ctx.domain_name, body, risk="medium",
                           prerequisites=["Disposer de comptes d'administration de niveau 1 (serveurs) et 2 (postes) pour les tâches courantes."],
                           explanation=[{"command": "Get-ADOrganizationalUnit", "explanation": "Liste les OU candidates pour la liaison de la GPO."}])


SCRIPT_SECTIONS = ("startup", "shutdown", "logon", "logoff")


def _unc_host(path: str) -> str | None:
    p = path.strip().strip('"')
    if not p.startswith("\\\\"):
        return None
    host = p[2:].split("\\")[0]
    return host or None


@register
class ScriptsOutsideDomain(_GpoSettingsCheck):
    id = "ADS-GPO-020"
    title = "Scripts et fichiers déployés par GPO hébergés hors du domaine"
    severity = "medium"
    gpmc_path = "Configuration ordinateur / utilisateur > Stratégies > Paramètres Windows > Scripts"
    description = ("Un script exécuté par GPO (démarrage, arrêt, ouverture ou fermeture de session), un fichier copié par les préférences GPO "
                   "(Files.xml) ou le script de l'attribut scriptPath d'un compte est lu depuis un serveur qui n'appartient pas au domaine.")
    technical_details = ("Le script s'exécute en SYSTEM (démarrage) ou sous l'identité de chaque utilisateur (ouverture de session). Quiconque contrôle "
                         "le serveur qui l'héberge (autre domaine, serveur non géré, nom DNS disponible) exécute du code sur toutes les machines visées.")
    risk = "Exécution de code à grande échelle par le propriétaire du serveur hébergeant le script."
    business_risk = "Compromission en masse des postes, dépendance de sécurité envers un tiers."
    detection = ("Chemin UNC (scripts.ini / psscripts.ini / Files.xml fromPath d'une GPO active, ou scriptPath d'un utilisateur actif) dont l'hôte n'est ni le domaine, "
                 "ni son nom NetBIOS, ni un ordinateur du domaine.")
    recommendation = "Déplacer les scripts dans SYSVOL (\\\\<domaine>\\NETLOGON ou le dossier de la GPO) et corriger les chemins."
    regression_risk = "Faible si le script est recopié à l'identique."
    validation_procedure = "Tous les chemins de scripts pointent vers le domaine."

    requires = ("gpos", "gpo_settings", "computers")

    def in_domain(self, ctx, host: str) -> bool:
        h = host.lower()
        root = ctx.domain_name.lower()
        if h == root or h.endswith("." + root) or h == (ctx.domain.netbios_name or "").lower():
            return True
        names = {c.name.lower() for c in ctx.snapshot.computers} | {(c.dns_hostname or "").lower() for c in ctx.snapshot.computers}
        return h in names

    def trust_of(self, ctx, host: str) -> str | None:
        h = host.lower()
        for t in ctx.snapshot.trusts:
            n = (t.target or t.name).lower()
            if h == n or h.endswith("." + n):
                return t.name
        return None

    def evaluate(self, ctx):
        from ..gpo_parse import b64, decode_text, parse_inf, PolicyParseError
        files = {f.gpo_id.lower(): f for f in ctx.snapshot.gpo_settings}
        objs = []
        for g in self.active(ctx):
            f = files.get(g.gpo_id)
            for kind in ("machine_scripts", "machine_psscripts", "user_scripts", "user_psscripts"):
                raw = getattr(f, kind, None) if f else None
                if not raw:
                    continue
                try:
                    sections = parse_inf(decode_text(b64(raw) or b""))
                except PolicyParseError as exc:
                    g.errors.append(f"{kind} : {exc}")
                    continue
                for sec in SCRIPT_SECTIONS:
                    for key, value in sections.get(sec, []):
                        if not key.lower().endswith("cmdline"):
                            continue
                        host = _unc_host(value)
                        if host and not self.in_domain(ctx, host):
                            objs.append(gpo_obj(g, f"script {sec}", value, "\\\\<domaine>\\SYSVOL ou NETLOGON", host=host,
                                                trusted_domain=self.trust_of(ctx, host), file=kind))
            for kind in ("machine_files", "user_files"):
                raw = getattr(f, kind, None) if f else None
                if not raw:
                    continue
                try:
                    xml_text = decode_text(b64(raw) or b"")
                except PolicyParseError as exc:
                    g.errors.append(f"{kind} : {exc}")
                    continue
                for src in re.findall(r'fromPath="([^"]*)"', xml_text):
                    host = _unc_host(src)
                    if host and not self.in_domain(ctx, host):
                        objs.append(gpo_obj(g, "fichier déployé (GPP Files)", src, "source dans SYSVOL", host=host,
                                            trusted_domain=self.trust_of(ctx, host), file=kind))
        if ctx.snapshot.module_ok("users"):
            for u in ctx.snapshot.users:
                host = _unc_host(u.script_path or "")
                if u.enabled and host and not self.in_domain(ctx, host):
                    objs.append(ObjectFinding(name=u.sam, object_type="user", distinguished_name=u.dn, sid=u.sid, attribute="scriptPath",
                                              current_value=u.script_path, recommended_value="script dans NETLOGON (chemin relatif)",
                                              details={"host": host, "trusted_domain": self.trust_of(ctx, host)}))
        return self.outcome(ctx, objs)

    def remediation(self, obj, ctx):
        body = f"""
# Script hébergé sur {comment_safe(str(obj.details.get('host')))} : {comment_safe(str(obj.current_value))}
# 1. Récupérer le script, le relire, puis le copier dans \\\\<domaine>\\NETLOGON (ou dans le dossier Scripts de la GPO).
# 2. Mettre à jour la GPO (console GPMC > Scripts) ou l'attribut scriptPath de l'utilisateur (chemin relatif à NETLOGON).
Get-ChildItem -LiteralPath ('\\\\' + $env:USERDNSDOMAIN + '\\NETLOGON') | Select-Object Name, LastWriteTime
"""
        return manual_step(self.id, f"Rapatrier dans SYSVOL le script de {obj.name}", obj.distinguished_name or obj.name, body,
                           risk="medium", modules=(),
                           prerequisites=["Relire le contenu du script avant de le recopier (il a pu être modifié par le propriétaire du serveur)."],
                           explanation=[{"command": "Get-ChildItem NETLOGON", "explanation": "Vérifie le contenu actuel du partage NETLOGON."}])


# --------------------------------------------------------------------------- audit policy on domain controllers
# Advanced audit subcategory GUIDs ({...-69AE-11D9-BED3-505054503030}) and the legacy category covering each of them.
AUDIT_SUFFIX = "-69ae-11d9-bed3-505054503030"
AUDIT_SUBCATEGORIES = {
    "0cce923f": ("Validation des informations d'identification (Credential Validation)", "AuditAccountLogon"),
    "0cce9242": ("Service d'authentification Kerberos (Kerberos Authentication Service)", "AuditAccountLogon"),
    "0cce9240": ("Opérations de ticket de service Kerberos (Kerberos Service Ticket Operations)", "AuditAccountLogon"),
    "0cce9236": ("Gestion des comptes d'ordinateur (Computer Account Management)", "AuditAccountManage"),
    "0cce9237": ("Gestion des groupes de sécurité (Security Group Management)", "AuditAccountManage"),
    "0cce9235": ("Gestion des comptes d'utilisateur (User Account Management)", "AuditAccountManage"),
    "0cce923b": ("Accès au service d'annuaire (Directory Service Access)", "AuditDSAccess"),
    "0cce923c": ("Modification du service d'annuaire (Directory Service Changes)", "AuditDSAccess"),
    "0cce9215": ("Ouverture de session (Logon)", "AuditLogonEvents"),
    "0cce921b": ("Ouverture de session spéciale (Special Logon)", "AuditLogonEvents"),
    "0cce922f": ("Modification de la stratégie d'audit (Audit Policy Change)", "AuditPolicyChange"),
    "0cce9228": ("Utilisation de privilèges sensibles (Sensitive Privilege Use)", "AuditPrivilegeUse"),
}


def audit_csv_success(text: str) -> set[str]:
    """Subcategory GUID prefixes (lower) audited for success in an audit.csv (Setting Value 1 = success, 3 = success and failure)."""
    import csv
    import io
    out = set()
    for row in csv.DictReader(io.StringIO(text)):
        guid = (row.get("Subcategory GUID") or "").strip().strip("{}").lower()
        try:
            value = int((row.get("Setting Value") or "").strip())
        except ValueError:
            continue
        if guid.endswith(AUDIT_SUFFIX) and value & 1:
            out.add(guid[:8])
    return out


@register
class DcAuditPolicy(_GpoSettingsCheck):
    id = "ADS-GPO-021"
    title = "Stratégie d'audit des contrôleurs de domaine incomplète"
    severity = "medium"
    gpmc_path = ("Configuration ordinateur > Stratégies > Paramètres Windows > Paramètres de sécurité > Configuration avancée de la stratégie d'audit "
                 "(GPO liée à l'OU Domain Controllers)")
    description = "Des sous-catégories d'audit essentielles ne sont auditées (en succès) par aucune GPO appliquée aux contrôleurs de domaine."
    technical_details = ("Sous-catégories attendues : validation des identifiants, authentification et tickets Kerberos, gestion des comptes et groupes, "
                         "accès et modifications de l'annuaire, ouvertures de session, modification de la stratégie d'audit, utilisation de privilèges sensibles. "
                         "Sources lues : audit.csv (audit avancé) et [Event Audit] de GptTmpl.inf (audit hérité) des GPO actives liées au domaine ou à "
                         "l'OU Domain Controllers. Limite : la précédence complète entre GPO n'est pas recalculée.")
    risk = "Les attaques sur l'annuaire (DCSync, modification de groupes, Kerberoasting) ne laissent aucune trace exploitable."
    business_risk = "Détection et investigation d'incident impossibles sur le cœur de l'identité."
    detection = "Sous-catégorie absente (ou sans succès) de toutes les GPO actives visant les DC, et catégorie héritée correspondante non auditée."
    recommendation = "Configurer l'audit avancé recommandé par Microsoft pour les DC et collecter les journaux dans le SIEM."
    references = [GPO_REF, {"title": "Advanced security audit policy settings (Microsoft Learn)",
                            "url": "https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/advanced-security-audit-policy-settings"}]
    regression_risk = "Faible : volume de journaux accru (dimensionner le journal Sécurité)."
    validation_procedure = "auditpol /get /category:* sur un DC : les sous-catégories listées sont auditées en succès."

    def evaluate(self, ctx):
        from ..gpo_parse import PolicyParseError, b64, decode_text
        targets = {ctx.dc_ou_dn, (ctx.domain.distinguished_name or "").lower()}
        files = {f.gpo_id.lower(): f for f in ctx.snapshot.gpo_settings}
        covered: set[str] = set()
        legacy: set[str] = set()
        sources = []
        for g in self.active(ctx):
            if not any(t.lower() in targets for t in g.links):
                continue
            f = files.get(g.gpo_id)
            if f and f.machine_audit_csv:
                try:
                    found = audit_csv_success(decode_text(b64(f.machine_audit_csv) or b""))
                except PolicyParseError as exc:
                    g.errors.append(f"audit.csv : {exc}")
                    found = set()
                if found:
                    covered |= found
                    sources.append(g.name)
            for key, value in g.inf_values("Event Audit"):
                try:
                    if int(value) & 1:
                        legacy.add(key)
                        sources.append(g.name)
                except ValueError:
                    continue
        objs = []
        for prefix, (label, cat) in AUDIT_SUBCATEGORIES.items():
            if prefix not in covered and cat not in legacy:
                objs.append(ObjectFinding(name="Domain Controllers", object_type="organizationalUnit", distinguished_name=ctx.dc_ou_dn or None,
                                          attribute=label, current_value="non audité en succès", recommended_value="Succès (et échec)",
                                          details={"subcategory_guid": "{" + prefix + AUDIT_SUFFIX + "}", "legacy_category": cat}))
        return self.outcome(ctx, objs, audit_sources=sorted(set(sources)))

    def remediation(self, obj, ctx):
        body = f"""
# Sur un DC : état effectif de l'audit
auditpol /get /category:*
# GPO des contrôleurs de domaine > {comment_safe(self.gpmc_path)}
#   Sous-catégorie : {comment_safe(str(obj.attribute))} ({comment_safe(str(obj.details.get('subcategory_guid')))}) -> Succès (et Échec)
# Activer aussi « Audit : force les paramètres de sous-catégorie de stratégie d'audit » pour que l'audit avancé prime sur l'audit hérité.
"""
        return manual_step(self.id, f"Auditer « {obj.attribute} » sur les DC", obj.distinguished_name or obj.name, body, risk="low", modules=(),
                           prerequisites=["Taille du journal Sécurité des DC adaptée (ou transfert vers un SIEM)."],
                           explanation=[{"command": "auditpol /get /category:*", "explanation": "Affiche la stratégie d'audit effective du DC."}])


# --------------------------------------------------------------------------- display specifiers
@register
class DisplaySpecifierCommands(_GpoSettingsCheck):
    id = "ADS-GPO-022"
    title = "Menus contextuels de l'annuaire lançant un programme externe"
    severity = "medium"
    requires = ("domain",)
    collection_commands = ["Get-ADObject -SearchBase CN=DisplaySpecifiers,<Configuration> -Properties adminContextMenu, shellContextMenu"]
    gpmc_path = "CN=DisplaySpecifiers,CN=Configuration (ADSI Edit)"
    description = ("Un display specifier ajoute aux consoles d'administration (ou à l'Explorateur) une commande de menu contextuel exécutant "
                   "un programme situé hors de SYSVOL / NETLOGON.")
    technical_details = ("Les attributs adminContextMenu / shellContextMenu acceptent des valeurs « <ordre>,<libellé>,<commande> ». La commande s'exécute "
                         "sous l'identité de l'administrateur qui clique sur le menu : si le programme est modifiable par un tiers ou hébergé hors du domaine, "
                         "c'est une exécution de code sous un compte privilégié.")
    risk = "Exécution de code avec les droits d'un administrateur utilisant les consoles AD."
    business_risk = "Compromission de comptes privilégiés."
    detection = "Valeur adminContextMenu/shellContextMenu à trois champs dont la commande n'est pas un chemin \\\\<domaine>\\(SYSVOL|NETLOGON)."
    recommendation = "Supprimer la valeur si elle n'est pas justifiée, ou déplacer le programme dans SYSVOL avec des droits d'écriture réservés aux administrateurs."
    references = [{"title": "Registering a static context menu item - display specifiers (Microsoft Learn)",
                   "url": "https://learn.microsoft.com/windows/win32/ad/registering-a-static-context-menu-item"}]
    regression_risk = "Faible : le menu personnalisé disparaît des consoles."
    validation_procedure = "Plus aucune commande de menu pointant hors de SYSVOL."

    def evaluate(self, ctx):
        d = ctx.domain
        if "display_specifier_commands" not in d.model_fields_set:
            return CheckOutcome("not_evaluated", message="Display specifiers non collectés (collecteur antérieur).")
        root = ctx.domain_name.lower()
        objs = []
        for m in d.display_specifier_commands:
            parts = m.value.split(",", 2)
            if len(parts) < 3:
                continue
            command = parts[2].strip().strip('"')
            low = command.lower()
            if re.match(r"^\\\\" + re.escape(root) + r"\\(sysvol|netlogon)\\", low):
                continue
            container = m.dn.split(",")[0][3:]
            objs.append(ObjectFinding(name=container, object_type="displaySpecifier", distinguished_name=m.dn, attribute=m.attribute,
                                      current_value=m.value, recommended_value="valeur supprimée ou programme dans SYSVOL",
                                      details={"command": command, "menu": parts[1].strip()}))
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        dn = q(obj.distinguished_name or "", "dn")
        body = f"""
Get-ADObject -Identity {dn} -Properties adminContextMenu, shellContextMenu | Select-Object -ExpandProperty {obj.attribute}
# Commande ajoutée : {comment_safe(str(obj.details.get('command')))}
# Après validation, retirer la valeur concernée (ADSI Edit, ou Set-ADObject -Remove @{{ {obj.attribute} = '<valeur exacte>' }}).
"""
        return manual_step(self.id, f"Retirer la commande de menu « {obj.details.get('menu')} »", obj.distinguished_name or obj.name, body,
                           risk="low", prerequisites=["Identifier l'outil d'administration qui a ajouté ce menu."],
                           explanation=[{"command": "Get-ADObject -Properties adminContextMenu", "explanation": "Affiche les valeurs de menu actuelles."}])


# --------------------------------------------------------------------------- write access on scripts / deployed files
@register
class WritableDeployedFiles(Check):
    id = "ADS-GPO-023"
    title = "Scripts ou fichiers déployés modifiables par des comptes non privilégiés"
    category = "gpo"
    severity = "high"
    description = ("Un script exécuté par GPO ou par l'attribut scriptPath, ou un fichier source copié par les préférences GPO, peut être modifié "
                   "(ou appartient à) un compte non privilégié.")
    technical_details = ("Le contenu de ces fichiers s'exécute sur toutes les machines ou pour tous les utilisateurs visés (souvent en SYSTEM au démarrage). "
                         "Un droit d'écriture, de modification de DACL ou de prise de possession accordé à un compte ordinaire est donc une exécution de code "
                         "à grande échelle. Seuls les droits d'écriture sont collectés (Get-Acl).")
    risk = "Exécution de code sur l'ensemble des postes ou sous l'identité de tous les utilisateurs, dont les administrateurs."
    business_risk = "Compromission en masse, voire du domaine."
    detection = "ACE Allow portant un droit d'écriture (écriture, ajout, suppression, WRITE_DAC, WRITE_OWNER, GENERIC_WRITE/ALL) pour un SID hors Tier 0, ou propriétaire hors Tier 0."
    recommendation = "Restreindre l'écriture aux administrateurs du domaine ; déplacer les fichiers dans SYSVOL / NETLOGON si nécessaire."
    references = [GPO_REF]
    requires = ("file_acls",)
    collection_commands = ["Get-Acl <script ou fichier référencé par scripts.ini, psscripts.ini, Files.xml ou scriptPath>"]
    regression_risk = "Faible : seuls les droits d'écriture des comptes non privilégiés sont retirés."
    validation_procedure = "Get-Acl : plus aucune ACE d'écriture pour un compte non privilégié, propriétaire Tier 0."

    def evaluate(self, ctx):
        objs = []
        for fa in ctx.snapshot.deployed_file_acls:
            if not fa.exists:
                continue
            name = fa.path.replace("/", "\\").rstrip("\\").split("\\")[-1]
            writers = [a for a in fa.aces if a.type == "Allow" and a.trustee_sid not in ctx.privileged_sids]
            for a in writers:
                objs.append(ObjectFinding(name=name, object_type=fa.kind, attribute=f"ACE {a.trustee or a.trustee_sid}", current_value=a.rights,
                                          recommended_value="lecture seule", sid=a.trustee_sid,
                                          details={"path": fa.path, "source": fa.source, "inherited": a.is_inherited,
                                                   "broad": ctx.broad_principal_name(a.trustee_sid) is not None}))
            if fa.owner_sid and fa.owner_sid not in ctx.privileged_sids:
                objs.append(ObjectFinding(name=name, object_type=fa.kind, attribute="propriétaire", current_value=fa.owner_sid,
                                          recommended_value="Administrators / Domain Admins", sid=fa.owner_sid,
                                          details={"path": fa.path, "source": fa.source}))
        sev = "critical" if any(o.details.get("broad") for o in objs) else None
        return CheckOutcome("fail" if objs else "pass", objs, severity_override=sev,
                            evidence={"files_analysed": len(ctx.snapshot.deployed_file_acls)})

    def remediation(self, obj, ctx):
        path = str(obj.details.get("path"))
        valid = q(path, "path") if len(path) < 1000 else None
        body = f"""
# Fichier : {comment_safe(path)} (référencé par {comment_safe(str(obj.details.get('source')))})
Get-Acl -LiteralPath {valid or "'<chemin>'"} | Format-List Owner, AccessToString
# Retirer l'écriture au principal concerné et réattribuer la propriété, par exemple :
#   icacls "<chemin>" /remove:g <compte>   puis   icacls "<chemin>" /setowner "Administrators"
# Si l'ACE est héritée, corriger le dossier parent.
"""
        return manual_step(self.id, f"Restreindre l'écriture sur {obj.name}", path, body, risk="medium", modules=(),
                           prerequisites=["Vérifier que le contenu du fichier n'a pas déjà été modifié (comparer avec une version de référence)."],
                           explanation=[{"command": "Get-Acl -LiteralPath", "explanation": "Affiche le propriétaire et les droits actuels du fichier."}])
