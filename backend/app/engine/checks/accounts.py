"""A. Sécurité des comptes."""
from __future__ import annotations

from ...powershell.literals import comment_safe, q
from ...powershell.templates import wrap
from ..base import UAC, AnalysisContext, Check, CheckOutcome, ObjectFinding, RemediationStep, has_flag, sid_rid
from ..registry import register
from . import computer_obj, fmt_days, user_obj
from ._common import REF, disable_account_step, manual_step, uac_step

USER_CMD = ("Get-ADUser -Filter * -Properties userAccountControl,lastLogonTimestamp,pwdLastSet,whenCreated,"
            "servicePrincipalName,adminCount,memberOf,primaryGroupID,sIDHistory,msDS-SupportedEncryptionTypes,"
            "msDS-AllowedToDelegateTo")
GROUP_CMD = "Get-ADGroupMember -Identity <groupe privilégié> -Recursive (+ résolution du chemin d'imbrication)"

SENSITIVE_ATTRS = ("userPassword", "unixUserPassword", "msSFU30Password", "orclCommonAttribute", "os400Password")


def _enabled_users(ctx: AnalysisContext):
    return [u for u in ctx.snapshot.users if u.enabled and sid_rid(u.sid) != 502]  # 502 = krbtgt


@register
class InactiveUsers(Check):
    id = "ADS-ACC-001"
    title = "Comptes utilisateurs actifs inutilisés"
    category = "accounts"
    severity = "medium"
    description = "Comptes activés sans connexion depuis plus de N jours (paramètre « inactive_days »)."
    technical_details = ("lastLogonTimestamp est répliqué avec un décalage pouvant atteindre 14 jours "
                         "(ms-DS-Logon-Time-Sync-Interval) : le seuil doit rester largement supérieur à cette valeur. "
                         "Les comptes jamais utilisés sont retenus s'ils ont été créés avant le seuil.")
    risk = "Un compte dormant n'est surveillé par personne : sa compromission (mot de passe ancien, réutilisé) passe inaperçue."
    business_risk = "Accès persistant non maîtrisé, non-conformité aux exigences de revue des accès (ISO 27001 A.5.18)."
    detection = "enabled = vrai ET (lastLogonTimestamp antérieur au seuil OU jamais connecté ET whenCreated antérieur au seuil)."
    recommendation = "Valider avec le propriétaire, puis désactiver le compte et le déplacer dans une OU de quarantaine avant suppression."
    references = [REF["privileged"]]
    requires = ("users",)
    collection_commands = [USER_CMD]
    prerequisites = ["Confirmer avec le responsable métier que le compte n'est plus utilisé (y compris par un service ou une tâche planifiée)."]
    regression_risk = "Moyen : un compte de service sans connexion interactive peut sembler inactif."
    validation_procedure = "Relire userAccountControl : le bit ACCOUNTDISABLE (0x2) doit être positionné."

    def evaluate(self, ctx):
        limit = ctx.settings["inactive_days"]
        objs = []
        for u in _enabled_users(ctx):
            last = ctx.days_since(u.last_logon)
            created = ctx.days_since(u.when_created)
            if (last is not None and last > limit) or (last is None and created is not None and created > limit):
                objs.append(user_obj(u, "lastLogonTimestamp", u.last_logon or "jamais",
                                     f"connexion < {limit} jours ou compte désactivé",
                                     inactive_for=fmt_days(last), when_created=u.when_created,
                                     has_spn=bool(u.spns)))
        return CheckOutcome("fail" if objs else "pass", objs, evidence={"threshold_days": limit})

    def remediation(self, obj, ctx):
        prereq = list(self.prerequisites)
        if obj.details.get("has_spn"):
            prereq.append("ATTENTION : ce compte porte un SPN ; il est probablement utilisé par un service.")
        return disable_account_step(self.id, obj, risk="medium", prerequisites=prereq,
                                    why="Désactive le compte : il ne peut plus s'authentifier, mais reste restaurable.")


@register
class PrivilegedPasswordNeverExpires(Check):
    id = "ADS-ACC-002"
    title = "Comptes privilégiés avec mot de passe sans expiration"
    category = "accounts"
    severity = "high"
    description = "Membres effectifs de groupes Tier 0 ayant le drapeau DONT_EXPIRE_PASSWORD."
    technical_details = "userAccountControl & 0x10000 (DONT_EXPIRE_PASSWORD) sur un compte membre direct ou imbriqué d'un groupe privilégié."
    risk = "Le mot de passe d'un compte à hauts privilèges peut rester inchangé indéfiniment, augmentant la fenêtre d'exploitation d'une fuite."
    business_risk = "Compromission durable du domaine en cas de fuite d'un mot de passe administrateur."
    detection = "Compte activé, membre effectif d'un groupe Tier 0, bit 0x10000 positionné."
    recommendation = "Retirer le drapeau et appliquer une politique de mot de passe fine (FGPP) adaptée aux administrateurs, ou passer à l'authentification par carte à puce."
    references = [REF["uac"], REF["fgpp"]]
    requires = ("users", "privileged_groups")
    collection_commands = [USER_CMD, GROUP_CMD]
    regression_risk = "Si le mot de passe est plus ancien que l'âge maximal du domaine, il expirera immédiatement."
    validation_procedure = "Le bit 0x10000 doit être à 0 après correction."

    def evaluate(self, ctx):
        max_age = ctx.snapshot.password_policy.max_age_days if ctx.snapshot.password_policy else None
        objs = []
        for u in _enabled_users(ctx):
            if ctx.is_tier0(u.dn, u.sid) and has_flag(u.uac, UAC.DONT_EXPIRE_PASSWORD):
                age = ctx.days_since(u.pwd_last_set)
                objs.append(user_obj(u, "userAccountControl", "DONT_EXPIRE_PASSWORD=1", "DONT_EXPIRE_PASSWORD=0",
                                     password_age=fmt_days(age), password_age_days=age, domain_max_age_days=max_age,
                                     groups=[k for k, _ in ctx.tier0_member_paths.get(u.dn.lower(), [])]))
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        prereq = ["Prévenir le titulaire du compte."]
        age, max_age = obj.details.get("password_age_days"), obj.details.get("domain_max_age_days")
        if age is not None and max_age and age > max_age:
            prereq.append(f"Le mot de passe a {int(age)} jours (> {int(max_age)} jours autorisés) : il expirera "
                          "immédiatement. Si le compte est utilisé par un service, planifier le changement de mot de passe.")
        return uac_step(self.id, obj, param="PasswordNeverExpires", value=False, flag=UAC.DONT_EXPIRE_PASSWORD,
                        title=f"Activer l'expiration du mot de passe de {obj.name}", risk="medium",
                        prerequisites=prereq, why="Retire DONT_EXPIRE_PASSWORD : la politique d'expiration du domaine/FGPP s'applique.")


@register
class PasswordNotRequired(Check):
    id = "ADS-ACC-003"
    title = "Comptes autorisés à ne pas avoir de mot de passe"
    category = "accounts"
    severity = "high"
    description = "Comptes utilisateurs activés avec le drapeau PASSWD_NOTREQD."
    technical_details = "userAccountControl & 0x20. Le compte peut se voir attribuer un mot de passe vide, quelle que soit la politique du domaine."
    risk = "Un mot de passe vide ou trivial permet une prise de contrôle immédiate du compte."
    business_risk = "Accès non autorisé au SI sans effort d'attaque."
    detection = "enabled = vrai ET userAccountControl & 0x20 ≠ 0."
    recommendation = "Retirer le drapeau puis s'assurer qu'un mot de passe conforme est défini."
    references = [REF["uac"]]
    requires = ("users",)
    collection_commands = [USER_CMD]
    regression_risk = "Faible : le retrait du drapeau ne change pas le mot de passe actuel."
    validation_procedure = "Le bit 0x20 doit être à 0 ; vérifier pwdLastSet."

    def evaluate(self, ctx):
        objs = [user_obj(u, "userAccountControl", "PASSWD_NOTREQD=1", "PASSWD_NOTREQD=0",
                         pwd_last_set=u.pwd_last_set, privileged=ctx.is_tier0(u.dn, u.sid))
                for u in _enabled_users(ctx) if has_flag(u.uac, UAC.PASSWD_NOTREQD)]
        sev = "critical" if any(o.details["privileged"] for o in objs) else None
        return CheckOutcome("fail" if objs else "pass", objs, severity_override=sev)

    def remediation(self, obj, ctx):
        prereq = []
        if obj.details.get("pwd_last_set") is None:
            prereq.append("Aucun mot de passe n'a jamais été défini (pwdLastSet = 0) : définir un mot de passe avant de retirer le drapeau.")
        return uac_step(self.id, obj, param="PasswordNotRequired", value=False, flag=UAC.PASSWD_NOTREQD,
                        title=f"Exiger un mot de passe pour {obj.name}", risk="low", prerequisites=prereq,
                        why="Retire PASSWD_NOTREQD : la politique de mot de passe du domaine s'appliquera au prochain changement.")


@register
class ReversibleEncryption(Check):
    id = "ADS-ACC-004"
    title = "Comptes stockant le mot de passe en chiffrement réversible"
    category = "accounts"
    severity = "high"
    description = "Comptes activés avec ENCRYPTED_TEXT_PWD_ALLOWED : le mot de passe est conservé de manière déchiffrable."
    technical_details = "userAccountControl & 0x80. Le mot de passe en clair est récupérable par quiconque peut lire les secrets du domaine (DCSync, sauvegarde NTDS.dit)."
    risk = "Exposition du mot de passe en clair, réutilisable sur d'autres systèmes."
    business_risk = "Fuite d'identifiants réutilisables hors AD (VPN, applications métiers)."
    detection = "enabled = vrai ET userAccountControl & 0x80 ≠ 0."
    recommendation = "Retirer le drapeau puis forcer un changement de mot de passe (le secret réversible existant n'est effacé qu'au prochain changement)."
    references = [REF["uac"]]
    requires = ("users",)
    collection_commands = [USER_CMD]
    regression_risk = "Faible, sauf protocoles hérités (CHAP, Digest) qui exigent ce stockage."
    validation_procedure = "Le bit 0x80 doit être à 0, puis pwdLastSet doit être postérieur à la correction."

    def evaluate(self, ctx):
        objs = [user_obj(u, "userAccountControl", "ENCRYPTED_TEXT_PWD_ALLOWED=1", "ENCRYPTED_TEXT_PWD_ALLOWED=0")
                for u in _enabled_users(ctx) if has_flag(u.uac, UAC.ENCRYPTED_TEXT_PWD_ALLOWED)]
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        return uac_step(self.id, obj, param="AllowReversiblePasswordEncryption", value=False,
                        flag=UAC.ENCRYPTED_TEXT_PWD_ALLOWED, title=f"Désactiver le chiffrement réversible pour {obj.name}",
                        risk="low", prerequisites=["Vérifier qu'aucune application n'utilise CHAP/Digest avec ce compte.",
                                                   "Après correction : forcer un changement de mot de passe."],
                        why="Retire ENCRYPTED_TEXT_PWD_ALLOWED ; le prochain mot de passe ne sera plus stocké de façon réversible.")


@register
class InactivePrivilegedAccounts(Check):
    id = "ADS-ACC-005"
    title = "Comptes administrateurs inutilisés"
    category = "accounts"
    severity = "high"
    description = ("Comptes membres de groupes Tier 0, activés, sans connexion depuis « privileged_inactive_days » jours. "
                   "Le compte Administrator intégré (RID 500) est exclu : il doit justement rester inutilisé (compte de secours, voir ADS-PRV-011).")
    technical_details = "Basé sur lastLogonTimestamp (précision ± 14 jours) et l'appartenance effective (récursive) aux groupes privilégiés."
    risk = "Un compte à privilèges élevés non utilisé n'a aucune raison de rester actif : il élargit la surface d'attaque sans bénéfice."
    business_risk = "Compromission complète du domaine via un compte oublié."
    detection = "Membre effectif Tier 0 ET enabled ET RID ≠ 500 ET (dernière connexion > seuil OU jamais connecté)."
    recommendation = "Retirer les privilèges ou désactiver le compte. Conserver uniquement des comptes d'urgence documentés et surveillés."
    references = [REF["privileged"]]
    requires = ("users", "privileged_groups")
    collection_commands = [USER_CMD, GROUP_CMD]
    regression_risk = "Élevé si le compte est un compte d'urgence (break-glass) : le documenter plutôt que le désactiver."
    validation_procedure = "Le compte doit être désactivé (0x2) ou ne plus être membre d'un groupe Tier 0."

    def evaluate(self, ctx):
        limit = ctx.settings["privileged_inactive_days"]
        objs = []
        for u in _enabled_users(ctx):
            if not ctx.is_tier0(u.dn, u.sid) or sid_rid(u.sid) == 500:
                continue
            last = ctx.days_since(u.last_logon)
            if last is None or last > limit:
                objs.append(user_obj(u, "lastLogonTimestamp", u.last_logon or "jamais", f"< {limit} jours",
                                     inactive_for=fmt_days(last), builtin_admin=sid_rid(u.sid) == 500,
                                     groups=[k for k, _ in ctx.tier0_member_paths.get(u.dn.lower(), [])]))
        return CheckOutcome("fail" if objs else "pass", objs, evidence={"threshold_days": limit})

    def remediation(self, obj, ctx):
        prereq = ["S'assurer qu'au moins deux comptes d'administration actifs et testés subsistent."]
        if obj.details.get("builtin_admin"):
            prereq.append("Compte Administrator intégré (RID 500) : souvent conservé comme compte d'urgence. "
                          "Préférer un mot de passe long sous séquestre et une alerte sur son utilisation.")
        return disable_account_step(self.id, obj, risk="high", prerequisites=prereq,
                                    why="Désactive le compte administrateur inutilisé ; ses appartenances sont conservées pour un éventuel retour arrière.")


@register
class SensitiveAttributes(Check):
    id = "ADS-ACC-006"
    title = "Mots de passe exposés dans des attributs lisibles"
    category = "accounts"
    severity = "high"
    description = "Attributs hérités (userPassword, unixUserPassword, msSFU30Password...) renseignés sur des comptes."
    technical_details = ("Ces attributs ne sont pas des secrets protégés par l'annuaire et sont souvent lisibles par tous les utilisateurs authentifiés. "
                         "Le collecteur n'enregistre que le NOM de l'attribut renseigné, jamais sa valeur.")
    risk = "Récupération de mots de passe (souvent en clair ou faiblement encodés) par n'importe quel utilisateur du domaine."
    business_risk = "Fuite d'identifiants triviale à exploiter."
    detection = "Présence d'une valeur dans l'un des attributs : " + ", ".join(SENSITIVE_ATTRS) + "."
    recommendation = "Effacer l'attribut et changer le mot de passe du compte, considéré comme exposé."
    requires = ("users",)
    collection_commands = ["Get-ADUser -LDAPFilter '(|(userPassword=*)(unixUserPassword=*)(msSFU30Password=*)(orclCommonAttribute=*)(os400Password=*))'"]
    regression_risk = "Faible, sauf intégration UNIX/NIS héritée qui lirait encore ces attributs."
    validation_procedure = "L'attribut ne doit plus contenir de valeur."

    def evaluate(self, ctx):
        objs = []
        for u in ctx.snapshot.users:
            for attr in u.sensitive_attributes:
                if attr in SENSITIVE_ATTRS:
                    objs.append(user_obj(u, attr, "renseigné (valeur non collectée)", "vide"))
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        dn = q(obj.distinguished_name or "", "dn")
        attr = q(obj.attribute or "", "attribute")
        count = ("@(Get-ADObject -Server $Server -Identity $Identity -Properties $Attr | "
                 "Select-Object -ExpandProperty $Attr -ErrorAction SilentlyContinue).Count")
        body = f"""
$Identity = {dn}
$Attr = {attr}
$ADS.before = {count}
Set-ADObject -Server $Server -Identity $Identity -Clear $Attr
$ADS.after = {count}
$ADS.compliant = ($ADS.after -eq 0)
"""
        verify = f"""
$Identity = {dn}
$Attr = {attr}
$ADS.after = {count}
$ADS.compliant = ($ADS.after -eq 0)
"""
        target = obj.distinguished_name or obj.name
        title = f"Effacer {obj.attribute} sur {obj.name}"
        return RemediationStep(
            title=title, risk="low",
            script=wrap("remediation", self.id, title, target, body),
            verification_script=wrap("verification", self.id, "Verify: " + title, target, verify),
            rollback_script=None,
            prerequisites=["Aucun retour arrière : la valeur n'est volontairement jamais collectée ni sauvegardée.",
                           "Changer ensuite le mot de passe du compte (valeur considérée comme compromise)."],
            explanation=[{"command": f"Set-ADObject -Identity <DN> -Clear {obj.attribute}",
                          "explanation": "Supprime toutes les valeurs de l'attribut. Seul le nombre de valeurs est journalisé."}],
            changes=[{"object": target, "attribute": obj.attribute, "before": "renseigné", "after": "vide"}])


@register
class PrivilegedDelegable(Check):
    id = "ADS-ACC-007"
    title = "Comptes privilégiés délégables"
    category = "accounts"
    severity = "medium"
    description = "Comptes Tier 0 sans « Le compte est sensible et ne peut pas être délégué » et hors du groupe Protected Users."
    technical_details = "userAccountControl & 0x100000 (NOT_DELEGATED) absent et compte non membre de Protected Users (RID 525)."
    risk = "Les identifiants de l'administrateur peuvent être délégués à un serveur compromis (délégation Kerberos) et réutilisés."
    business_risk = "Élévation vers le contrôle total du domaine depuis un serveur applicatif compromis."
    detection = "Membre effectif Tier 0, activé, sans NOT_DELEGATED ni appartenance à Protected Users."
    recommendation = "Positionner NOT_DELEGATED sur tous les comptes d'administration ; ajouter les comptes humains à Protected Users après tests."
    references = [REF["protected_users"]]
    requires = ("users", "privileged_groups")
    collection_commands = [USER_CMD, GROUP_CMD]
    regression_risk = "Faible pour NOT_DELEGATED. Protected Users désactive NTLM, DES/RC4 et le cache d'identifiants : à tester."
    validation_procedure = "Le bit 0x100000 doit être positionné."

    def evaluate(self, ctx):
        pu = ctx.groups_by_key.get("protected_users")
        pu_members = {m.dn.lower() for m in pu.effective_members} if pu else set()
        objs = [user_obj(u, "userAccountControl", "NOT_DELEGATED=0", "NOT_DELEGATED=1", protected_users=False)
                for u in _enabled_users(ctx)
                if ctx.is_tier0(u.dn, u.sid) and not has_flag(u.uac, UAC.NOT_DELEGATED) and u.dn.lower() not in pu_members]
        return CheckOutcome("fail" if objs else "pass", objs,
                            evidence={"protected_users_collected": pu is not None})

    def remediation(self, obj, ctx):
        return uac_step(self.id, obj, param="AccountNotDelegated", value=True, flag=UAC.NOT_DELEGATED,
                        title=f"Marquer {obj.name} comme sensible (non délégable)", risk="low",
                        prerequisites=["Vérifier que le compte n'est pas utilisé par une application reposant sur la délégation Kerberos."],
                        why="Positionne NOT_DELEGATED : le KDC refusera de délivrer des tickets délégables pour ce compte.")


@register
class BuiltinAdminPasswordAge(Check):
    id = "ADS-ACC-008"
    title = "Mot de passe ancien sur le compte Administrator intégré"
    category = "accounts"
    severity = "medium"
    description = "Le mot de passe du compte RID 500 n'a pas été changé depuis « admin_password_max_age_days » jours."
    technical_details = "pwdLastSet du compte dont le SID se termine par -500. Ce compte n'est jamais verrouillé par la politique de verrouillage."
    risk = "Mot de passe probablement connu d'anciens administrateurs ou présent dans d'anciennes sauvegardes/documentations."
    business_risk = "Accès administrateur total par des personnes n'en ayant plus le droit."
    detection = "RID 500, âge du mot de passe > seuil."
    recommendation = "Changer le mot de passe (long, aléatoire, conservé sous séquestre) et surveiller l'utilisation du compte."
    references = [REF["privileged"]]
    requires = ("users",)
    collection_commands = [USER_CMD]
    regression_risk = "Faible, sauf si le compte est (à tort) utilisé par des services."
    validation_procedure = "pwdLastSet doit être postérieur à la correction."

    def evaluate(self, ctx):
        limit = ctx.settings["admin_password_max_age_days"]
        objs = []
        for u in ctx.snapshot.users:
            if sid_rid(u.sid) == 500 and u.sid.startswith(ctx.domain_sid):
                age = ctx.days_since(u.pwd_last_set)
                if age is None or age > limit:
                    objs.append(user_obj(u, "pwdLastSet", u.pwd_last_set or "jamais", f"< {limit} jours",
                                         password_age=fmt_days(age)))
        return CheckOutcome("fail" if objs else "pass", objs, evidence={"threshold_days": limit})

    def remediation(self, obj, ctx):
        dn = q(obj.distinguished_name or "", "dn")
        body = f"""
$Identity = {dn}
# AD Sentinel ne manipule jamais de mot de passe : saisie interactive par l'administrateur.
$NewPassword = Read-Host -AsSecureString -Prompt 'Nouveau mot de passe (25 caractères ou plus)'
Set-ADAccountPassword -Server $Server -Identity $Identity -Reset -NewPassword $NewPassword
$ADS.after = (Get-ADUser -Server $Server -Identity $Identity -Properties pwdLastSet).pwdLastSet
"""
        return manual_step(self.id, f"Changer le mot de passe de {obj.name}", obj.distinguished_name or obj.name, body,
                           risk="low", prerequisites=["Exécuter interactivement depuis un poste d'administration Tier 0.",
                                                      "Placer le nouveau mot de passe sous séquestre (coffre-fort)."],
                           explanation=[{"command": "Set-ADAccountPassword -Reset -NewPassword (Read-Host -AsSecureString)",
                                         "explanation": "Réinitialise le mot de passe ; la saisie reste locale à la console de l'administrateur."}])


@register
class SidHistory(Check):
    id = "ADS-ACC-009"
    title = "Comptes avec historique de SID (sIDHistory)"
    category = "accounts"
    severity = "medium"
    description = "Comptes portant des SID d'un autre domaine (ou du même domaine) dans sIDHistory."
    technical_details = ("sIDHistory est ajouté au jeton d'accès. Un SID privilégié (RID 500/512/518/519, S-1-5-32-544) ou un SID du domaine "
                         "courant dans sIDHistory est un indicateur classique de persistance (attaque SID History).")
    risk = "Élévation de privilèges silencieuse : le compte hérite des droits des SID historiques."
    business_risk = "Porte dérobée invisible dans les appartenances de groupes."
    detection = "sIDHistory non vide ; criticité portée à CRITIQUE si un SID est privilégié ou appartient au domaine courant."
    recommendation = "Après fin de migration et re-permissionnement des ressources, supprimer les valeurs sIDHistory."
    references = [REF["sid_filtering"]]
    requires = ("users",)
    collection_commands = ["Get-ADUser -LDAPFilter '(sIDHistory=*)' -Properties sIDHistory"]
    regression_risk = "Moyen : perte d'accès aux ressources encore autorisées via l'ancien SID."
    validation_procedure = "sIDHistory ne doit plus contenir la valeur supprimée."

    def evaluate(self, ctx):
        objs, critical = [], False
        for u in ctx.snapshot.users:
            for sid in u.sid_history:
                rid = sid_rid(sid)
                dangerous = rid in (500, 512, 516, 518, 519) or sid == "S-1-5-32-544" or sid.startswith(ctx.domain_sid + "-")
                critical |= dangerous
                objs.append(user_obj(u, "sIDHistory", sid, "(vide)", privileged_or_same_domain=dangerous))
        return CheckOutcome("fail" if objs else "pass", objs, severity_override="critical" if critical else None)

    def remediation(self, obj, ctx):
        dn = q(obj.distinguished_name or "", "dn")
        sid = q(str(obj.current_value), "sid")
        cap = "@((Get-ADUser -Server $Server -Identity $Identity -Properties sIDHistory).sIDHistory | ForEach-Object { $_.Value })"
        body = f"""
$Identity = {dn}
$Sid = {sid}
$ADS.before = {cap}
Set-ADUser -Server $Server -Identity $Identity -Remove @{{ sIDHistory = $Sid }}
$ADS.after = {cap}
$ADS.compliant = -not ($ADS.after -contains $Sid)
"""
        verify = f"""
$Identity = {dn}
$Sid = {sid}
$ADS.after = {cap}
$ADS.compliant = -not ($ADS.after -contains $Sid)
"""
        target = obj.distinguished_name or obj.name
        title = f"Supprimer {obj.current_value} de sIDHistory de {obj.name}"
        return RemediationStep(
            title=title, risk="medium", rollback_script=None,
            script=wrap("remediation", self.id, title, target, body),
            verification_script=wrap("verification", self.id, "Verify: " + title, target, verify),
            prerequisites=["Retour arrière impossible : sIDHistory ne peut être réécrit que par un outil de migration (ADMT).",
                           "Vérifier qu'aucune ressource n'est encore accessible uniquement via ce SID historique."],
            explanation=[{"command": "Set-ADUser -Identity <DN> -Remove @{ sIDHistory = '<SID>' }",
                          "explanation": "Retire la seule valeur ciblée de sIDHistory."}],
            changes=[{"object": target, "attribute": "sIDHistory", "before": obj.current_value, "after": "(retiré)"}])


@register
class GuestEnabled(Check):
    id = "ADS-ACC-010"
    title = "Compte Invité (Guest) activé"
    category = "accounts"
    severity = "medium"
    description = "Le compte intégré Guest (RID 501) est activé."
    technical_details = "Le compte Guest permet des accès anonymes déguisés et ne doit jamais être activé dans un domaine."
    risk = "Accès aux ressources partagées sans identifiant nominatif."
    business_risk = "Accès non traçable aux données."
    detection = "Compte RID 501 du domaine avec enabled = vrai."
    recommendation = "Désactiver le compte Guest."
    requires = ("users",)
    collection_commands = [USER_CMD]
    regression_risk = "Très faible."
    validation_procedure = "Le compte doit être désactivé."

    def evaluate(self, ctx):
        objs = [user_obj(u, "enabled", True, False) for u in ctx.snapshot.users
                if sid_rid(u.sid) == 501 and u.sid.startswith(ctx.domain_sid) and u.enabled]
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        return disable_account_step(self.id, obj, risk="low", prerequisites=[],
                                    why="Désactive le compte Invité intégré.")


@register
class PasswordNeverExpiresAll(Check):
    id = "ADS-ACC-011"
    title = "Comptes avec mot de passe sans expiration"
    category = "accounts"
    severity = "low"
    description = ("Comptes utilisateurs activés, non privilégiés, ayant le drapeau DONT_EXPIRE_PASSWORD "
                   "(les comptes Tier 0 sont traités par ADS-ACC-002).")
    technical_details = "userAccountControl & 0x10000. Le mot de passe échappe à l'âge maximal de la politique du domaine et des FGPP."
    risk = "Mots de passe anciens, potentiellement réutilisés ou déjà divulgués, toujours valides."
    business_risk = "Accès durable en cas de fuite d'identifiants."
    detection = "enabled = vrai ET non membre Tier 0 ET userAccountControl & 0x10000 ≠ 0."
    recommendation = ("Retirer le drapeau pour les comptes nominatifs ; pour les comptes de service, migrer vers des gMSA "
                      "(mot de passe géré et renouvelé automatiquement).")
    references = [REF["uac"], REF["password_policy"]]
    requires = ("users", "privileged_groups")
    collection_commands = [USER_CMD, GROUP_CMD]
    regression_risk = "Moyen : un compte de service dont le mot de passe expire peut interrompre une application."
    validation_procedure = "Le bit 0x10000 doit être à 0."

    def evaluate(self, ctx):
        objs = []
        for u in _enabled_users(ctx):
            if has_flag(u.uac, UAC.DONT_EXPIRE_PASSWORD) and not ctx.is_tier0(u.dn, u.sid):
                age = ctx.days_since(u.pwd_last_set)
                objs.append(user_obj(u, "userAccountControl", "DONT_EXPIRE_PASSWORD=1", "DONT_EXPIRE_PASSWORD=0",
                                     password_age=fmt_days(age), has_spn=bool(u.spns)))
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        prereq = ["Prévenir le titulaire du compte : son mot de passe sera soumis à l'expiration."]
        if obj.details.get("has_spn"):
            prereq.append("Ce compte porte un SPN (compte de service) : préférer une migration vers un gMSA ; "
                          "sinon planifier le renouvellement du mot de passe dans l'application.")
        return uac_step(self.id, obj, param="PasswordNeverExpires", value=False, flag=UAC.DONT_EXPIRE_PASSWORD,
                        title=f"Activer l'expiration du mot de passe de {obj.name}", risk="medium", prerequisites=prereq,
                        why="Retire DONT_EXPIRE_PASSWORD : l'âge maximal de la politique de mot de passe s'applique.")


# Default primary groups (RID): users -> Domain Users (513), Guest -> Domain Guests (514),
# computers -> Domain Computers (515), DCs -> Domain Controllers (516), RODCs -> Read-only DCs (521).
USER_PRIMARY = {513}
COMPUTER_PRIMARY = {515, 516, 521}


@register
class NonDefaultPrimaryGroup(Check):
    id = "ADS-ACC-012"
    title = "Groupe principal modifié (appartenance masquée)"
    category = "accounts"
    severity = "medium"
    description = "Comptes dont l'attribut primaryGroupID ne désigne pas le groupe par défaut (Domain Users / Domain Computers)."
    technical_details = ("L'appartenance au groupe principal n'est pas stockée dans l'attribut member du groupe mais dans primaryGroupID du compte : "
                         "elle n'apparaît pas dans la plupart des outils (onglet Membres, Get-ADGroup -Properties member). "
                         "C'est une technique classique pour dissimuler une appartenance privilégiée.")
    risk = "Appartenance à un groupe (éventuellement privilégié) invisible aux revues d'accès."
    business_risk = "Privilèges non maîtrisés, persistance d'un attaquant."
    detection = ("Utilisateur : primaryGroupID ≠ 513 (514 toléré pour le compte Guest). "
                 "Ordinateur : primaryGroupID ∉ {515, 516, 521}.")
    recommendation = "Rétablir primaryGroupID à 513 (utilisateurs) ou 515 (ordinateurs) après analyse du groupe visé."
    references = [{"title": "primaryGroupID attribute (Microsoft Learn)", "url": "https://learn.microsoft.com/windows/win32/adschema/a-primarygroupid"}]
    requires = ("users", "computers")
    collection_commands = [USER_CMD, "Get-ADComputer -Filter * -Properties primaryGroupID"]
    regression_risk = "Moyen : le compte perd l'appartenance implicite au groupe visé (vérifier qu'elle n'est pas légitime)."
    validation_procedure = "primaryGroupID = 513 (utilisateur) ou 515 (ordinateur)."

    def evaluate(self, ctx):
        objs = []
        for u in ctx.snapshot.users:
            pg = u.primary_group_id
            if pg is None or pg in USER_PRIMARY or (sid_rid(u.sid) == 501 and pg == 514):
                continue
            objs.append(user_obj(u, "primaryGroupID", pg, 513, target_rid=513,
                                 group_sid=f"{ctx.domain_sid}-{pg}", privileged=ctx.is_tier0(sid=f"{ctx.domain_sid}-{pg}")))
        for c in ctx.snapshot.computers:
            pg = c.primary_group_id
            if pg is None or pg in COMPUTER_PRIMARY:
                continue
            objs.append(computer_obj(c, "primaryGroupID", pg, 515, target_rid=515,
                                     group_sid=f"{ctx.domain_sid}-{pg}", privileged=ctx.is_tier0(sid=f"{ctx.domain_sid}-{pg}")))
        sev = "critical" if any(o.details["privileged"] for o in objs) else None
        return CheckOutcome("fail" if objs else "pass", objs, severity_override=sev)

    def remediation(self, obj, ctx):
        dn = q(obj.distinguished_name or "", "dn")
        target_rid = int(obj.details["target_rid"])
        old = int(obj.current_value)
        target_sid = q(f"{ctx.domain_sid}-{target_rid}", "sid")
        cap = "(Get-ADObject -Server $Server -Identity $Identity -Properties primaryGroupID).primaryGroupID"
        body = f"""
$Identity = {dn}
$TargetGroup = Get-ADGroup -Server $Server -Identity {target_sid} -Properties member
$ADS.before = {cap}
if ($ADS.before -ne {old}) {{ throw 'primaryGroupID a changé depuis la collecte : relancer un audit avant correction.' }}
if (-not ($TargetGroup.member -contains $Identity)) {{ Add-ADGroupMember -Server $Server -Identity $TargetGroup -Members $Identity }}
Set-ADObject -Server $Server -Identity $Identity -Replace @{{ primaryGroupID = {target_rid} }}
$ADS.after = {cap}
$ADS.compliant = ($ADS.after -eq {target_rid})
"""
        rollback = f"""
$Identity = {dn}
Set-ADObject -Server $Server -Identity $Identity -Replace @{{ primaryGroupID = {old} }}
$ADS.after = {cap}
$ADS.compliant = ($ADS.after -eq {old})
"""
        verify = f"""
$Identity = {dn}
$ADS.after = {cap}
$ADS.compliant = ($ADS.after -eq {target_rid})
"""
        target = obj.distinguished_name or obj.name
        title = f"Rétablir le groupe principal par défaut de {obj.name}"
        prereq = [f"Identifier le groupe actuellement désigné (SID {obj.details.get('group_sid')}) et vérifier que cette appartenance n'est pas requise.",
                  "Lors du changement, Active Directory convertit l'ancienne appartenance principale en appartenance explicite : "
                  "la retirer ensuite du groupe si elle n'est pas légitime."]
        return RemediationStep(
            title=title, risk="medium", prerequisites=prereq,
            script=wrap("remediation", self.id, title, target, body),
            rollback_script=wrap("rollback", self.id, "Rollback: " + title, target, rollback),
            verification_script=wrap("verification", self.id, "Verify: " + title, target, verify),
            explanation=[
                {"command": "Get-ADGroup <SID du groupe par défaut> -Properties member",
                 "explanation": "Le compte doit être membre explicite du groupe cible avant qu'il devienne son groupe principal ; il y est ajouté si besoin."},
                {"command": f"Set-ADObject -Replace @{{ primaryGroupID = {target_rid} }}",
                 "explanation": "Rétablit le groupe principal par défaut : l'appartenance cachée devient visible (attribut member)."},
            ],
            changes=[{"object": target, "attribute": "primaryGroupID", "before": old, "after": target_rid}])


@register
class ComputerReversibleEncryption(Check):
    id = "ADS-ACC-013"
    title = "Comptes ordinateurs avec chiffrement réversible du mot de passe"
    category = "accounts"
    severity = "medium"
    description = "Comptes ordinateurs activés ayant le drapeau ENCRYPTED_TEXT_PWD_ALLOWED."
    technical_details = "userAccountControl & 0x80 sur un objet computer : le mot de passe machine est stocké sous une forme réversible."
    risk = "Récupération du mot de passe machine en clair par un attaquant ayant accès à la base NTDS (silver tickets, accès au poste)."
    business_risk = "Compromission des serveurs ou postes concernés."
    detection = "Objet computer activé ET userAccountControl & 0x80 ≠ 0."
    recommendation = "Retirer le drapeau ; le mot de passe machine sera stocké de façon non réversible à son prochain renouvellement automatique."
    references = [REF["uac"]]
    requires = ("computers",)
    collection_commands = ["Get-ADComputer -Filter * -Properties userAccountControl"]
    regression_risk = "Faible."
    validation_procedure = "Le bit 0x80 doit être à 0."

    def evaluate(self, ctx):
        objs = [computer_obj(c, "userAccountControl", "ENCRYPTED_TEXT_PWD_ALLOWED=1", "ENCRYPTED_TEXT_PWD_ALLOWED=0")
                for c in ctx.snapshot.computers if c.enabled and has_flag(c.uac, UAC.ENCRYPTED_TEXT_PWD_ALLOWED)]
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        return uac_step(self.id, obj, param="AllowReversiblePasswordEncryption", value=False, flag=UAC.ENCRYPTED_TEXT_PWD_ALLOWED,
                        title=f"Retirer le chiffrement réversible du compte ordinateur {obj.name}", risk="low", prerequisites=[],
                        why="Retire ENCRYPTED_TEXT_PWD_ALLOWED ; la forme réversible disparaît au prochain changement du mot de passe machine.")


PROTECTED_KEYS = ("enterprise_admins", "domain_admins", "schema_admins", "administrators", "account_operators",
                  "server_operators", "backup_operators", "print_operators", "domain_controllers",
                  "read_only_domain_controllers", "replicator", "key_admins", "enterprise_key_admins")


@register
class OrphanAdminCount(Check):
    id = "ADS-ACC-014"
    title = "Anciens comptes privilégiés encore marqués adminCount=1"
    category = "accounts"
    severity = "low"
    description = "Comptes ayant adminCount = 1 alors qu'ils ne sont plus membres d'aucun groupe protégé par AdminSDHolder."
    technical_details = ("SDProp positionne adminCount = 1 et désactive l'héritage des permissions sur les membres des groupes protégés. "
                         "Ces marques ne sont pas retirées quand le compte quitte le groupe : il garde une ACL figée, non gérée par les délégations de son OU.")
    risk = ("Comptes hors de la gouvernance des délégations (ACL figée), souvent d'anciens administrateurs encore actifs ; "
            "le mot de passe peut ne pas être réinitialisable par le support.")
    business_risk = "Dette de privilèges, revues d'accès faussées."
    detection = ("adminCount = 1 ET compte non membre effectif des groupes protégés (Administrators, Domain/Enterprise/Schema Admins, "
                 "opérateurs, Replicator, Domain Controllers, Key Admins) ET RID ∉ {500, 502}.")
    recommendation = "Effacer adminCount et réactiver l'héritage des permissions sur l'objet."
    references = [REF["adminsdholder"]]
    requires = ("users", "privileged_groups")
    collection_commands = [USER_CMD, GROUP_CMD]
    regression_risk = "Faible : l'objet reprend les permissions héritées de son OU."
    validation_procedure = "adminCount absent et héritage des permissions actif sur l'objet."

    def evaluate(self, ctx):
        if "replicator" not in ctx.groups_by_key:
            return CheckOutcome("not_evaluated", message="Groupe Replicator non collecté (collecteur antérieur) : impossible d'exclure ses membres.")
        protected = set()
        for key in PROTECTED_KEYS:
            g = ctx.groups_by_key.get(key)
            if g:
                protected.update(m.dn.lower() for m in g.effective_members)
        objs = [user_obj(u, "adminCount", 1, "(absent)") for u in ctx.snapshot.users
                if u.admin_count == 1 and sid_rid(u.sid) not in (500, 502) and u.dn.lower() not in protected]
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        dn = q(obj.distinguished_name or "", "dn")
        open_de = (
            "$Path = 'LDAP://' + $Server + '/' + ($Identity -replace '/', '\\/')\n"
            "$DE = New-Object System.DirectoryServices.DirectoryEntry($Path)\n"
            "$DE.Options.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl\n"
            "$DE.RefreshCache(@('nTSecurityDescriptor'))"
        )
        sddl = "$DE.ObjectSecurity.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)"
        cap = "(Get-ADObject -Server $Server -Identity $Identity -Properties adminCount).adminCount"
        state = f"[ordered]@{{ adminCount = {cap}; inheritance_blocked = $DE.ObjectSecurity.AreAccessRulesProtected; sddl = {sddl} }}"
        body = f"""
$Identity = {dn}
{open_de}
$ADS.before = {state}
Set-ADObject -Server $Server -Identity $Identity -Clear adminCount
$SD = $DE.ObjectSecurity
$SD.SetAccessRuleProtection($false, $true)
$DE.ObjectSecurity = $SD
$DE.CommitChanges()
$DE.RefreshCache(@('nTSecurityDescriptor'))
$ADS.after = {state}
$ADS.compliant = (-not $ADS.after.adminCount) -and (-not $ADS.after.inheritance_blocked)
"""
        rollback = f"""
$Identity = {dn}
{open_de}
if (-not $Before.before.sddl) {{ throw 'Aucun SDDL sauvegardé : retour arrière impossible.' }}
Set-ADObject -Server $Server -Identity $Identity -Replace @{{ adminCount = 1 }}
$SD = $DE.ObjectSecurity
$SD.SetSecurityDescriptorSddlForm([string]$Before.before.sddl, [System.Security.AccessControl.AccessControlSections]::Access)
$DE.ObjectSecurity = $SD
$DE.CommitChanges()
$DE.RefreshCache(@('nTSecurityDescriptor'))
$ADS.after = {state}
$ADS.compliant = ($ADS.after.sddl -eq [string]$Before.before.sddl)
"""
        verify = f"""
$Identity = {dn}
{open_de}
$ADS.after = {state}
$ADS.compliant = (-not $ADS.after.adminCount) -and (-not $ADS.after.inheritance_blocked)
"""
        target = obj.distinguished_name or obj.name
        title = f"Retirer adminCount et réactiver l'héritage sur {obj.name}"
        return RemediationStep(
            title=title, risk="low",
            prerequisites=["Confirmer que le compte n'est plus membre d'aucun groupe protégé (sinon SDProp rétablira adminCount dans l'heure).",
                           "La DACL complète (SDDL) est sauvegardée pour le retour arrière."],
            script=wrap("remediation", self.id, title, target, body),
            rollback_script=wrap("rollback", self.id, "Rollback: " + title, target, rollback, needs_before_state=True),
            verification_script=wrap("verification", self.id, "Verify: " + title, target, verify),
            explanation=[
                {"command": "Set-ADObject -Clear adminCount", "explanation": "Retire la marque laissée par SDProp."},
                {"command": "SetAccessRuleProtection($false, $true)",
                 "explanation": "Réactive l'héritage des permissions depuis l'OU ; les ACE explicites existantes sont conservées."},
                {"command": "SetSecurityDescriptorSddlForm (rollback)", "explanation": "Le retour arrière restaure exactement la DACL sauvegardée et adminCount = 1."},
            ],
            changes=[{"object": target, "attribute": "adminCount / héritage DACL", "before": "1 / bloqué", "after": "(absent) / actif"}])


@register
class ReplicationConflictObjects(Check):
    id = "ADS-ACC-015"
    title = "Objets dupliqués par conflit de réplication (CNF)"
    category = "accounts"
    severity = "low"
    description = "Comptes utilisateurs ou ordinateurs dont le nom contient « CNF: » (objet créé en double sur deux DC)."
    technical_details = ("Lorsqu'un même objet est créé simultanément sur deux DC, la réplication conserve les deux et renomme l'un d'eux "
                         "« <nom>\\0ACNF:<GUID> ». Le doublon garde ses propres attributs et appartenances.")
    risk = "Comptes fantômes non gérés, appartenances incohérentes, erreurs d'authentification."
    business_risk = "Hygiène de l'annuaire, comptes non maîtrisés."
    detection = "distinguishedName contenant « CNF: »."
    recommendation = "Comparer le doublon et l'original, transférer ce qui est nécessaire, puis supprimer le doublon."
    references = [{"title": "Active Directory replication conflict objects (Microsoft Learn)",
                   "url": "https://learn.microsoft.com/troubleshoot/windows-server/active-directory/delete-conflict-objects"}]
    requires = ("users", "computers")
    collection_commands = [USER_CMD, "Get-ADComputer -Filter *"]
    regression_risk = "Moyen : vérifier quel objet est réellement utilisé avant suppression."
    validation_procedure = "Plus aucun objet dont le DN contient « CNF: »."

    def evaluate(self, ctx):
        objs = [user_obj(u, "distinguishedName", u.dn, "(doublon supprimé)") for u in ctx.snapshot.users if "CNF:" in u.dn]
        objs += [computer_obj(c, "distinguishedName", c.dn, "(doublon supprimé)") for c in ctx.snapshot.computers if "CNF:" in c.dn]
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        dn = q(obj.distinguished_name or "", "dn")
        body = f"""
# 1. Comparer le doublon avec l'objet d'origine (même nom sans le suffixe CNF) : dernière connexion, appartenances, SID.
Get-ADObject -Identity {dn} -Properties objectSid, lastLogonTimestamp, memberOf, whenCreated
# 2. Une fois le doublon identifié comme inutilisé, le supprimer (opération non réversible sans corbeille AD) :
# Remove-ADObject -Identity <DN du doublon> -Confirm
"""
        return manual_step(self.id, f"Analyser puis supprimer le doublon {obj.name}", obj.distinguished_name or obj.name, body, risk="medium",
                           prerequisites=["Vérifier que l'objet conservé est bien celui utilisé (SID référencé dans les ACL et appartenances)."],
                           explanation=[{"command": "Get-ADObject -Properties ...", "explanation": "Compare les deux objets avant décision."},
                                        {"command": "Remove-ADObject (commenté)", "explanation": "Suppression à lancer manuellement après validation."}])


@register
class UpnSamCollision(Check):
    id = "ADS-ACC-016"
    title = "UPN en collision avec le nom d'un autre compte"
    category = "accounts"
    severity = "medium"
    description = ("Comptes dont le userPrincipalName est identique à celui d'un autre compte, ou dont la partie avant « @ » "
                   "correspond au sAMAccountName d'un autre compte.")
    technical_details = ("Lors d'une authentification par nom (Kerberos, mappage de certificat), un UPN ambigu peut être résolu vers un autre compte "
                         "que celui attendu. Ces collisions servent à usurper un compte en modifiant l'UPN d'un compte contrôlé (attaques de mappage "
                         "faible de certificats, confusion de noms).")
    risk = "Usurpation d'identité d'un autre compte, potentiellement privilégié."
    business_risk = "Escalade de privilèges et actions imputées à un tiers."
    detection = "UPN identique entre deux comptes, OU préfixe d'UPN ≠ son propre sAMAccountName ET = sAMAccountName d'un autre compte."
    recommendation = "Aligner l'UPN sur le compte concerné (ou sur l'adresse de messagerie de son titulaire) et supprimer toute ambiguïté."
    references = [{"title": "KB5014754: Certificate-based authentication changes on Windows domain controllers (Microsoft)",
                   "url": "https://support.microsoft.com/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16"}]
    requires = ("users", "computers")
    collection_commands = [USER_CMD + ",userPrincipalName"]
    regression_risk = "Moyen : le titulaire devra s'authentifier avec le nouvel UPN."
    validation_procedure = "Plus aucune collision d'UPN ni de préfixe d'UPN avec un sAMAccountName tiers."

    def evaluate(self, ctx):
        sams = {u.sam.lower(): u for u in ctx.snapshot.users}
        sams.update({(c.sam or c.name + "$").lower(): c for c in ctx.snapshot.computers})
        by_upn: dict[str, list] = {}
        for u in ctx.snapshot.users:
            if u.upn:
                by_upn.setdefault(u.upn.lower(), []).append(u)
        objs = []
        for u in ctx.snapshot.users:
            if not u.upn:
                continue
            prefix = u.upn.split("@")[0].lower()
            twins = [o for o in by_upn[u.upn.lower()] if o is not u]
            other = sams.get(prefix)
            if twins:
                objs.append(user_obj(u, "userPrincipalName", u.upn, "UPN unique", collides_with=[t.sam for t in twins],
                                     target_privileged=any(ctx.is_tier0(t.dn, t.sid) for t in twins)))
            elif prefix != u.sam.lower() and other is not None and other is not u:
                target = getattr(other, "sam", None) or getattr(other, "name", "")
                privileged = ctx.is_tier0(getattr(other, "dn", None), getattr(other, "sid", None))
                objs.append(user_obj(u, "userPrincipalName", u.upn, f"préfixe différent de « {target} »",
                                     collides_with=[target], target_privileged=privileged))
        sev = "high" if any(o.details.get("target_privileged") for o in objs) else None
        return CheckOutcome("fail" if objs else "pass", objs, severity_override=sev)

    def remediation(self, obj, ctx):
        dn = q(obj.distinguished_name or "", "dn")
        body = f"""
# Comptes en collision : {comment_safe(", ".join(obj.details.get("collides_with") or []))}
Get-ADUser -Identity {dn} -Properties userPrincipalName, mail | Select-Object SamAccountName, UserPrincipalName, Mail
# Après accord du titulaire, définir un UPN non ambigu, par exemple :
# Set-ADUser -Identity <DN> -UserPrincipalName '<nouvel UPN>'
"""
        return manual_step(self.id, f"Lever l'ambiguïté de l'UPN de {obj.name}", obj.distinguished_name or obj.name, body, risk="medium",
                           prerequisites=["Choisir le nouvel UPN avec le titulaire (il sert d'identifiant de connexion)."],
                           explanation=[{"command": "Get-ADUser -Properties userPrincipalName", "explanation": "Affiche l'UPN actuel avant décision."}])


@register
class DnsHostnameMismatch(Check):
    id = "ADS-ACC-017"
    title = "Ordinateurs dont le dNSHostName ne correspond pas au nom"
    category = "accounts"
    severity = "medium"
    description = "Comptes ordinateurs activés dont le premier libellé de dNSHostName diffère du nom du compte."
    technical_details = ("dNSHostName est repris dans les certificats machine et dans les SPN. Un compte machine contrôlé par un attaquant "
                         "(créé via MachineAccountQuota) dont dNSHostName imite celui d'un DC peut obtenir un certificat au nom du DC "
                         "(CVE-2022-26923) ou détourner des tickets.")
    risk = "Usurpation d'identité d'un serveur, voire d'un contrôleur de domaine."
    business_risk = "Compromission du domaine dans le pire cas."
    detection = "Ordinateur activé avec dNSHostName dont le premier libellé ≠ sAMAccountName sans « $ ». Critique si dNSHostName est celui d'un DC."
    recommendation = "Vérifier l'origine du compte ; corriger dNSHostName ou supprimer le compte s'il est illégitime."
    references = [{"title": "CVE-2022-26923 - Active Directory Domain Services Elevation of Privilege (Microsoft)",
                   "url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-26923"}]
    requires = ("computers", "domain_controllers")
    collection_commands = ["Get-ADComputer -Filter * -Properties dNSHostName"]
    regression_risk = "Faible pour un compte légitime renommé (la valeur correcte est rétablie)."
    validation_procedure = "dNSHostName commence par le nom du compte."

    def evaluate(self, ctx):
        dc_hosts = {dc.hostname.lower() for dc in ctx.snapshot.domain_controllers}
        objs = []
        for c in ctx.snapshot.computers:
            if not c.enabled or not c.dns_hostname:
                continue
            label = c.dns_hostname.split(".")[0].lower()
            names = {(c.sam or "").rstrip("$").lower(), c.name.lower()}
            if label not in names:
                spoof = c.dns_hostname.lower() in dc_hosts and c.dn.lower() not in ctx.dc_computer_dns
                objs.append(computer_obj(c, "dNSHostName", c.dns_hostname, f"{(c.sam or c.name).rstrip('$').lower()}.{ctx.domain_name}",
                                         spoofs_dc=spoof, creator_sid=c.creator_sid))
        sev = "critical" if any(o.details.get("spoofs_dc") for o in objs) else None
        return CheckOutcome("fail" if objs else "pass", objs, severity_override=sev)

    def remediation(self, obj, ctx):
        dn = q(obj.distinguished_name or "", "dn")
        body = f"""
Get-ADComputer -Identity {dn} -Properties dNSHostName, servicePrincipalName, mS-DS-CreatorSID, whenCreated
# Si le compte est légitime : Set-ADComputer -Identity <DN> -DNSHostName '<nom>.<domaine>'
# S'il a été créé par un utilisateur (mS-DS-CreatorSID) pour imiter un serveur : le désactiver et enquêter.
"""
        return manual_step(self.id, f"Analyser le dNSHostName de {obj.name}", obj.distinguished_name or obj.name, body,
                           risk="critical" if obj.details.get("spoofs_dc") else "medium",
                           prerequisites=["Identifier le créateur du compte (mS-DS-CreatorSID) et la date de création."],
                           explanation=[{"command": "Get-ADComputer -Properties dNSHostName, mS-DS-CreatorSID",
                                         "explanation": "Rassemble les éléments d'enquête avant toute correction."}])


@register
class LapsReadableByJoiner(Check):
    id = "ADS-ACC-018"
    title = "Mot de passe LAPS lisible par l'utilisateur qui a joint l'ordinateur"
    category = "accounts"
    severity = "medium"
    description = "Ordinateurs gérés par LAPS, joints au domaine par un utilisateur non privilégié qui en est resté propriétaire."
    technical_details = ("Un utilisateur qui joint un poste grâce au MachineAccountQuota devient propriétaire de l'objet ordinateur "
                         "(mS-DS-CreatorSID). Le propriétaire peut modifier la DACL et s'accorder la lecture du mot de passe LAPS de l'administrateur local.")
    risk = "Obtention du mot de passe administrateur local du poste par son ancien « joigneur »."
    business_risk = "Compromission des postes concernés et mouvements latéraux."
    detection = "Ordinateur activé, géré par LAPS, mS-DS-CreatorSID renseigné ET propriétaire de l'objet non privilégié."
    recommendation = "Réattribuer la propriété des objets ordinateurs à Domain Admins (ou au groupe de déploiement) ; ramener le MachineAccountQuota à 0."
    references = [REF["laps"], REF["maq"]]
    requires = ("computers",)
    collection_commands = ["Get-ADComputer -Filter * -Properties mS-DS-CreatorSID, nTSecurityDescriptor (propriétaire)"]
    regression_risk = "Faible."
    validation_procedure = "Le propriétaire de l'objet ordinateur est Domain Admins."

    def evaluate(self, ctx):
        objs = []
        for c in ctx.snapshot.computers:
            if (c.enabled and (c.laps_windows or c.laps_legacy) and c.creator_sid and c.owner_sid
                    and c.owner_sid not in ctx.privileged_sids):
                objs.append(computer_obj(c, "owner", c.owner_sid, "Domain Admins", owner_sid=c.owner_sid, creator_sid=c.creator_sid))
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        from .permissions import SensitiveObjectOwner
        step = SensitiveObjectOwner().remediation(obj, ctx)
        step.script = step.script.replace("ADS-ACL-008", self.id)
        step.rollback_script = (step.rollback_script or "").replace("ADS-ACL-008", self.id)
        step.verification_script = (step.verification_script or "").replace("ADS-ACL-008", self.id)
        step.prerequisites = step.prerequisites + ["Après le changement de propriétaire, vérifier qu'aucune ACE explicite n'accorde encore la lecture LAPS à l'ancien propriétaire."]
        return step


@register
class SmartcardStaleHash(Check):
    id = "ADS-ACC-019"
    title = "Comptes à carte à puce obligatoire dont le hash n'est jamais renouvelé"
    category = "accounts"
    severity = "medium"
    description = "Comptes exigeant la carte à puce (SMARTCARD_REQUIRED) dont le secret NTLM n'a pas changé depuis « smartcard_password_max_age_days » jours."
    technical_details = ("Lorsque la carte à puce est obligatoire, Windows génère un mot de passe aléatoire que personne ne connaît, mais son hash NT "
                         "reste utilisable (pass-the-hash) et ne change jamais, sauf rotation automatique (niveau fonctionnel 2016) ou bascule manuelle du drapeau.")
    risk = "Un hash volé une fois reste valable indéfiniment : accès permanent au compte sans la carte."
    business_risk = "Persistance d'un attaquant sur des comptes réputés fortement protégés."
    detection = "Compte activé, userAccountControl & 0x40000, pwdLastSet antérieur au seuil."
    recommendation = "Renouveler le secret (désactiver puis réactiver « carte à puce requise ») et activer la rotation automatique (ADS-ACC-020)."
    references = [REF["uac"]]
    requires = ("users",)
    collection_commands = [USER_CMD]
    regression_risk = "Faible : la connexion par carte n'est pas affectée ; les sessions NTLM ouvertes devront se réauthentifier."
    validation_procedure = "pwdLastSet récent et drapeau SMARTCARD_REQUIRED toujours positionné."

    def evaluate(self, ctx):
        limit = ctx.settings["smartcard_password_max_age_days"]
        objs = []
        for u in _enabled_users(ctx):
            if has_flag(u.uac, UAC.SMARTCARD_REQUIRED):
                age = ctx.days_since(u.pwd_last_set)
                if age is None or age > limit:
                    objs.append(user_obj(u, "pwdLastSet", u.pwd_last_set or "jamais", f"< {limit} jours", hash_age=fmt_days(age),
                                         privileged=ctx.is_tier0(u.dn, u.sid)))
        sev = "high" if any(o.details["privileged"] for o in objs) else None
        return CheckOutcome("fail" if objs else "pass", objs, severity_override=sev, evidence={"threshold_days": limit})

    def remediation(self, obj, ctx):
        dn = q(obj.distinguished_name or "", "dn")
        cap = "Get-ADUser -Server $Server -Identity $Identity -Properties pwdLastSet, userAccountControl"
        body = f"""
$Identity = {dn}
$Old = {cap}
$ADS.before = [ordered]@{{ pwdLastSet = $Old.pwdLastSet; uac = $Old.userAccountControl }}
Set-ADUser -Server $Server -Identity $Identity -SmartcardLogonRequired $false
Set-ADUser -Server $Server -Identity $Identity -SmartcardLogonRequired $true
$New = {cap}
$ADS.after = [ordered]@{{ pwdLastSet = $New.pwdLastSet; uac = $New.userAccountControl }}
$ADS.compliant = ([int64]$New.pwdLastSet -gt [int64]$Old.pwdLastSet) -and (($New.userAccountControl -band 0x40000) -ne 0)
"""
        verify = f"""
$Identity = {dn}
$New = {cap}
$ADS.after = [ordered]@{{ pwdLastSet = $New.pwdLastSet; uac = $New.userAccountControl }}
$ADS.compliant = (($New.userAccountControl -band 0x40000) -ne 0)
"""
        target = obj.distinguished_name or obj.name
        title = f"Renouveler le secret NTLM du compte à carte à puce {obj.name}"
        return RemediationStep(
            title=title, risk="low",
            prerequisites=["Le retour arrière n'a pas de sens ici : l'ancien secret ne doit pas être restauré.",
                           "Prévenir le titulaire : les sessions ou applications utilisant NTLM devront se réauthentifier."],
            script=wrap("remediation", self.id, title, target, body),
            verification_script=wrap("verification", self.id, "Verify: " + title, target, verify),
            explanation=[{"command": "Set-ADUser -SmartcardLogonRequired $false puis $true",
                          "explanation": "La réactivation du drapeau génère un nouveau mot de passe aléatoire : le hash précédent devient inutilisable."}],
            changes=[{"object": target, "attribute": "secret NTLM (pwdLastSet)", "before": obj.current_value, "after": "renouvelé"}])


@register
class SmartcardRotationDisabled(Check):
    id = "ADS-ACC-020"
    title = "Rotation automatique des secrets des comptes à carte à puce désactivée"
    category = "accounts"
    severity = "low"
    description = "Des comptes exigent la carte à puce mais le domaine n'active pas la rotation automatique de leur secret NTLM."
    technical_details = ("Au niveau fonctionnel Windows Server 2016, l'attribut msDS-ExpirePasswordsOnSmartCardOnlyAccounts du domaine fait expirer "
                         "le secret des comptes à carte à puce selon la politique de mot de passe : les DC le renouvellent automatiquement.")
    risk = "Les hashs des comptes à carte à puce restent valables indéfiniment."
    business_risk = "Persistance d'un attaquant."
    detection = "Au moins un compte activé avec SMARTCARD_REQUIRED ET msDS-ExpirePasswordsOnSmartCardOnlyAccounts différent de TRUE."
    recommendation = "Passer le domaine au niveau fonctionnel 2016 puis activer msDS-ExpirePasswordsOnSmartCardOnlyAccounts."
    references = [REF["uac"]]
    requires = ("users", "domain")
    collection_commands = ["Get-ADObject <domaine> -Properties msDS-ExpirePasswordsOnSmartCardOnlyAccounts"]
    regression_risk = "Faible ; vérifier que les applications ne mettent pas en cache le hash de ces comptes."
    validation_procedure = "msDS-ExpirePasswordsOnSmartCardOnlyAccounts = TRUE sur l'objet domaine."

    def evaluate(self, ctx):
        sc = [u for u in _enabled_users(ctx) if has_flag(u.uac, UAC.SMARTCARD_REQUIRED)]
        if not sc:
            return CheckOutcome("pass", message="Aucun compte à carte à puce obligatoire.")
        d = ctx.domain
        if "smartcard_pwd_rotation" not in d.model_fields_set or d.smartcard_pwd_rotation is None:
            return CheckOutcome("not_evaluated", message="Attribut msDS-ExpirePasswordsOnSmartCardOnlyAccounts non lu.")
        if d.smartcard_pwd_rotation:
            return CheckOutcome("pass")
        return CheckOutcome("fail", [ObjectFinding(name=ctx.domain_name, object_type="domain", distinguished_name=d.distinguished_name,
                                                   attribute="msDS-ExpirePasswordsOnSmartCardOnlyAccounts", current_value="FALSE / absent",
                                                   recommended_value="TRUE", details={"smartcard_accounts": len(sc), "domain_mode": d.domain_mode})])

    def remediation(self, obj, ctx):
        dn = q(obj.distinguished_name or "", "dn")
        attr = "'msDS-ExpirePasswordsOnSmartCardOnlyAccounts'"
        cap = f"(Get-ADObject -Server $Server -Identity $Identity -Properties {attr}).{attr}"
        def body(v):
            return f"""
$Identity = {dn}
$ADS.before = {cap}
Set-ADObject -Server $Server -Identity $Identity -Replace @{{ {attr} = ${v} }}
$ADS.after = {cap}
$ADS.compliant = ($ADS.after -eq ${v})
"""
        verify = f"""
$Identity = {dn}
$ADS.after = {cap}
$ADS.compliant = ($ADS.after -eq $true)
"""
        title = "Activer la rotation des secrets des comptes à carte à puce"
        return RemediationStep(
            title=title, risk="low",
            prerequisites=[f"Niveau fonctionnel du domaine Windows Server 2016 ou supérieur (actuel : {obj.details.get('domain_mode')})."],
            script=wrap("remediation", self.id, title, obj.distinguished_name or obj.name, body("true")),
            rollback_script=wrap("rollback", self.id, "Rollback: " + title, obj.distinguished_name or obj.name, body("false")),
            verification_script=wrap("verification", self.id, "Verify: " + title, obj.distinguished_name or obj.name, verify),
            explanation=[{"command": "Set-ADObject <domaine> -Replace @{'msDS-ExpirePasswordsOnSmartCardOnlyAccounts' = $true}",
                          "explanation": "Les DC renouvelleront automatiquement le secret des comptes à carte à puce selon la politique de mot de passe."}],
            changes=[{"object": obj.distinguished_name, "attribute": "msDS-ExpirePasswordsOnSmartCardOnlyAccounts", "before": "FALSE", "after": "TRUE"}])


@register
class MigrationAuditGroups(Check):
    id = "ADS-ACC-021"
    title = "Groupe d'audit de migration sIDHistory (« $$$ ») encore présent"
    category = "accounts"
    severity = "low"
    description = "Un groupe dont le nom se termine par « $$$ » subsiste dans le domaine."
    technical_details = ("La migration de l'historique de SID (ADMT, DsAddSidHistory) exige un groupe local « <NetBIOS source>$$$ » dans le domaine source, "
                         "qui doit rester vide. Sa présence indique une migration passée ou en cours, et donc des comptes porteurs de sIDHistory.")
    risk = "Trace d'une migration non terminée : possibles sIDHistory résiduels et paramétrage d'audit hérité de la migration."
    business_risk = "Hygiène de l'annuaire."
    detection = "Groupe dont le sAMAccountName se termine par « $$$ »."
    recommendation = "Terminer la migration, nettoyer les sIDHistory (ADS-ACC-009) puis supprimer le groupe."
    references = [{"title": "Configuring the source and target domains for SID history migration (Microsoft Learn)",
                   "url": "https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc974410(v=ws.10)"}]
    requires = ("domain",)
    collection_commands = ["Get-ADGroup -LDAPFilter '(sAMAccountName=*$$$)'"]
    regression_risk = "Aucun si plus aucune migration n'est en cours."
    validation_procedure = "Plus aucun groupe « *$$$ »."

    def evaluate(self, ctx):
        d = ctx.domain
        if "migration_groups" not in d.model_fields_set:
            return CheckOutcome("not_evaluated", message="Groupes de migration non collectés (collecteur antérieur).")
        objs = [ObjectFinding(name=g.name, object_type="group", distinguished_name=g.dn, attribute="sAMAccountName", current_value=g.name,
                              recommended_value="groupe supprimé") for g in d.migration_groups]
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        dn = q(obj.distinguished_name or "", "dn")
        body = f"""
Get-ADGroup -Identity {dn} -Properties member, whenCreated | Select-Object Name, whenCreated, @{{ n = 'Membres'; e = {{ $_.member.Count }} }}
# Si la migration est terminée : supprimer le groupe (Utilisateurs et ordinateurs AD), après nettoyage des sIDHistory.
"""
        return manual_step(self.id, f"Supprimer le groupe de migration {obj.name}", obj.distinguished_name or obj.name, body, risk="low",
                           prerequisites=["Confirmer auprès de l'équipe projet que plus aucune migration ADMT n'est en cours."],
                           explanation=[{"command": "Get-ADGroup -Properties member", "explanation": "Vérifie que le groupe est vide et identifie sa date de création."}])
