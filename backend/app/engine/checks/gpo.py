"""D. Stratégies de groupe (GPO)."""
from __future__ import annotations

from ...powershell.literals import comment_safe, q
from ...powershell.templates import wrap
from ..base import AnalysisContext, Check, CheckOutcome, ObjectFinding, RemediationStep
from ..registry import register
from ._common import REF, manual_step

GPO_CMD = "Get-GPO -All ; Get-GPPermission -Guid <id> -All ; gPLink des OU, du domaine et des sites"
EDIT_LEVELS = {"GpoEdit", "GpoEditDeleteModifySecurity", "GpoCustom"}


def gpo_obj(g, attribute=None, current=None, recommended=None, **details) -> ObjectFinding:
    return ObjectFinding(name=g.name, object_type="gpo", distinguished_name=g.dn, attribute=attribute,
                         current_value=current, recommended_value=recommended,
                         details={"gpo_id": g.id, "status": g.status, **details})


def _tier0_targets(ctx: AnalysisContext) -> set[str]:
    targets = set()
    if ctx.domain:
        targets.add(ctx.domain.distinguished_name.lower())
        targets.add(f"ou=domain controllers,{ctx.domain.distinguished_name}".lower())
    return targets


@register
class GppPasswords(Check):
    id = "ADS-GPO-001"
    title = "Mots de passe dans les préférences de stratégie de groupe (cpassword)"
    category = "gpo"
    severity = "critical"
    description = "Des fichiers XML de préférences GPO dans SYSVOL contiennent un attribut cpassword."
    technical_details = ("La clé AES de chiffrement de cpassword a été publiée par Microsoft (MS14-025) : le mot de passe est déchiffrable par tout "
                         "utilisateur du domaine pouvant lire SYSVOL. Le collecteur ne relève que l'emplacement, jamais la valeur.")
    risk = "Récupération immédiate de mots de passe (souvent administrateurs locaux ou comptes de service)."
    business_risk = "Compromission de nombreux postes ou serveurs par réutilisation du mot de passe."
    detection = "Fichiers Groups.xml, Services.xml, ScheduledTasks.xml, DataSources.xml, Printers.xml, Drives.xml contenant cpassword=\"<non vide>\"."
    recommendation = "Supprimer la préférence via la GPMC, changer immédiatement le mot de passe du compte concerné, déployer Windows LAPS pour les administrateurs locaux."
    references = [REF["gpp"], REF["laps"]]
    requires = ("gpp",)
    collection_commands = ["Get-ChildItem \\\\<domaine>\\SYSVOL\\<domaine>\\Policies -Recurse -Include Groups.xml,Services.xml,... | Select-String 'cpassword=\"[^\"]+\"'"]
    regression_risk = "Faible : la préférence doit être remplacée (LAPS, gMSA) avant suppression."
    validation_procedure = "Relancer la collecte : aucun fichier ne doit contenir de cpassword non vide."

    def evaluate(self, ctx):
        objs = [ObjectFinding(name=p.account_name or p.file.rsplit("\\", 1)[-1], object_type="sysvolFile",
                              distinguished_name=None, attribute="cpassword", current_value="présent (valeur non collectée)",
                              recommended_value="absent", details={"file": p.file, "gpo_id": p.gpo_id, "element": p.element,
                                                                   "account": p.account_name, "changed": p.changed})
                for p in ctx.snapshot.gpp_passwords]
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        f = q(str(obj.details.get("file", "")), "path")
        account = comment_safe(str(obj.details.get("account") or "?"))
        body = f"""
# 1. Identifier la GPO et la préférence concernée
$File = {f}
Select-String -LiteralPath $File -Pattern 'cpassword' -List | Select-Object Path, LineNumber
# 2. Dans la GPMC : supprimer l'élément de préférence (ne pas éditer le XML à la main).
# 3. Changer le mot de passe du compte « {account} » partout où il est utilisé.
# 4. Remplacer par Windows LAPS (administrateurs locaux) ou par un gMSA (comptes de service).
"""
        return manual_step(self.id, f"Supprimer le mot de passe GPP ({obj.name})", str(obj.details.get("file")), body,
                           risk="medium", modules=(),
                           prerequisites=["Le mot de passe est considéré comme compromis : le changer même après suppression du fichier."],
                           explanation=[{"command": "Select-String cpassword", "explanation": "Localise la préférence dans le fichier."},
                                        {"command": "GPMC", "explanation": "La suppression via l'éditeur garantit la cohérence GPC/GPT et le versionnement."}])


def _gpperm_step(check_id, g, perm, new_level: str, prereq: list[str]) -> RemediationStep | None:
    if not perm.get("trustee"):
        return None
    guid = q(g["gpo_id"], "guid")
    trustee = q(perm["trustee"], "name")
    ttype = {"user": "User", "computer": "Computer"}.get((perm.get("trustee_type") or "").lower(), "Group")
    old = perm["permission"] if perm["permission"] in ("GpoRead", "GpoApply", "GpoEdit", "GpoEditDeleteModifySecurity") else None
    cap = "(Get-GPPermission -Guid $Guid -TargetName $Trustee -TargetType $Type -ErrorAction SilentlyContinue).Permission.ToString()"
    body = f"""
$Guid = {guid}
$Trustee = {trustee}
$Type = '{ttype}'
$ADS.before = {cap}
Set-GPPermission -Guid $Guid -TargetName $Trustee -TargetType $Type -PermissionLevel {new_level} -Replace
$ADS.after = {cap}
$ADS.compliant = ($ADS.after -eq '{new_level}')
"""
    verify = f"""
$Guid = {guid}
$Trustee = {trustee}
$Type = '{ttype}'
$ADS.after = {cap}
$ADS.compliant = @('GpoRead', 'GpoApply') -contains $ADS.after
"""
    rollback = None
    if old:
        rollback = wrap("rollback", check_id, f"Rollback: {perm['trustee']} sur {g['name']}", g["gpo_id"], f"""
$Guid = {guid}
$Trustee = {trustee}
$Type = '{ttype}'
Set-GPPermission -Guid $Guid -TargetName $Trustee -TargetType $Type -PermissionLevel {old} -Replace
$ADS.after = {cap}
$ADS.compliant = $true
""", modules=("GroupPolicy",), pin_server=False)
    title = f"Réduire les droits de {perm['trustee']} sur la GPO {g['name']} à {new_level}"
    return RemediationStep(
        title=title, risk="medium", prerequisites=prereq,
        script=wrap("remediation", check_id, title, g["gpo_id"], body, modules=("GroupPolicy",), pin_server=False),
        verification_script=wrap("verification", check_id, "Verify: " + title, g["gpo_id"], verify, modules=("GroupPolicy",), pin_server=False),
        rollback_script=rollback,
        explanation=[{"command": f"Set-GPPermission -PermissionLevel {new_level} -Replace",
                      "explanation": "Remplace le niveau de droit du principal (GPC et SYSVOL mis à jour de façon cohérente)."}],
        changes=[{"object": g["name"], "attribute": f"Permission {perm['trustee']}", "before": perm["permission"], "after": new_level}])


@register
class GpoEditableByEveryone(Check):
    id = "ADS-GPO-002"
    title = "GPO modifiables par tous les utilisateurs"
    category = "gpo"
    severity = "critical"
    description = "Un principal large (Everyone, Authenticated Users, Domain Users, Domain Computers...) peut modifier une GPO."
    technical_details = "Un droit GpoEdit/GpoEditDeleteModifySecurity/GpoCustom accordé à un groupe large permet à n'importe qui d'injecter tâches planifiées ou scripts dans la GPO."
    risk = "Exécution de code sur toutes les machines ciblées par la GPO (potentiellement les DC)."
    business_risk = "Compromission à grande échelle et rançongiciel distribué par GPO."
    detection = "Permission d'édition (non refusée) dont le SID est un principal large."
    recommendation = "Ramener ces principaux à GpoApply (lecture + application) afin de conserver le filtrage de sécurité."
    references = [{"title": "Set-GPPermission (Microsoft Learn)", "url": "https://learn.microsoft.com/powershell/module/grouppolicy/set-gppermission"}]
    requires = ("gpos",)
    collection_commands = [GPO_CMD]
    regression_risk = "Faible : GpoApply conserve l'application de la GPO."
    validation_procedure = "Get-GPPermission ne doit plus montrer de niveau d'édition pour ces principaux."

    def evaluate(self, ctx):
        objs = []
        for g in ctx.snapshot.gpos:
            for p in g.permissions:
                if p.denied or p.permission not in EDIT_LEVELS or not p.trustee_sid:
                    continue
                broad = ctx.broad_principal_name(p.trustee_sid)
                if broad:
                    objs.append(gpo_obj(g, f"Permission {p.trustee or broad}", p.permission, "GpoApply",
                                        perm={"trustee": p.trustee or broad, "trustee_sid": p.trustee_sid,
                                              "trustee_type": p.trustee_type, "permission": p.permission}))
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        g = {"gpo_id": obj.details["gpo_id"], "name": obj.name}
        return _gpperm_step(self.id, g, obj.details["perm"], "GpoApply",
                            ["Vérifier le filtrage de sécurité de la GPO après modification."])


@register
class Tier0GpoEditableByNonAdmins(Check):
    id = "ADS-GPO-003"
    title = "GPO critiques modifiables par des comptes non privilégiés"
    category = "gpo"
    severity = "high"
    description = "Une GPO liée à la racine du domaine ou à l'OU Domain Controllers est modifiable par un principal non Tier 0."
    technical_details = "La modification d'une GPO appliquée aux DC équivaut à un accès administrateur au domaine : seuls les comptes Tier 0 doivent pouvoir l'éditer."
    risk = "Élévation de privilèges vers administrateur du domaine."
    business_risk = "Compromission complète de l'annuaire."
    detection = "GPO liée au domaine ou à OU=Domain Controllers ET permission d'édition pour un SID hors Tier 0 et hors principaux larges (traités par ADS-GPO-002)."
    recommendation = "Ramener ces principaux à GpoRead ; déléguer la gestion des GPO critiques uniquement à des comptes Tier 0."
    requires = ("gpos", "privileged_groups")
    collection_commands = [GPO_CMD]
    regression_risk = "Moyen : l'équipe concernée ne pourra plus modifier la GPO."
    validation_procedure = "Get-GPPermission : aucun droit d'édition hors comptes Tier 0."

    def evaluate(self, ctx):
        targets = _tier0_targets(ctx)
        objs = []
        for g in ctx.snapshot.gpos:
            linked = [l.target_dn for l in g.links if l.target_dn.lower() in targets]
            if not linked:
                continue
            for p in g.permissions:
                if p.denied or p.permission not in EDIT_LEVELS or not p.trustee_sid:
                    continue
                if ctx.broad_principal_name(p.trustee_sid) or p.trustee_sid in ctx.privileged_sids:
                    continue
                objs.append(gpo_obj(g, f"Permission {p.trustee}", p.permission, "GpoRead", linked_to=linked,
                                    perm={"trustee": p.trustee, "trustee_sid": p.trustee_sid,
                                          "trustee_type": p.trustee_type, "permission": p.permission}))
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        g = {"gpo_id": obj.details["gpo_id"], "name": obj.name}
        return _gpperm_step(self.id, g, obj.details["perm"], "GpoRead",
                            ["Confirmer avec le propriétaire de la délégation que ce droit n'est plus nécessaire."])


@register
class GpoNotApplied(Check):
    id = "ADS-GPO-004"
    title = "GPO non appliquées"
    category = "gpo"
    severity = "low"
    description = "GPO non liées, dont tous les liens sont désactivés, ou dont tous les paramètres sont désactivés."
    technical_details = "Ces GPO n'ont aucun effet mais restent modifiables et peuvent être réactivées par erreur ou malveillance ; elles brouillent les audits."
    risk = "Dette de configuration, risque de réactivation non maîtrisée de paramètres obsolètes."
    business_risk = "Coût d'exploitation et erreurs de configuration."
    detection = "Aucun lien, ou tous les liens désactivés, ou GpoStatus = AllSettingsDisabled."
    recommendation = "Sauvegarder (Backup-GPO) puis supprimer les GPO inutiles après validation."
    requires = ("gpos",)
    collection_commands = [GPO_CMD]
    regression_risk = "Faible si la GPO est sauvegardée."
    validation_procedure = "La GPO n'existe plus ou est liée et active."

    def evaluate(self, ctx):
        objs = []
        for g in ctx.snapshot.gpos:
            if not g.links:
                reason = "aucun lien"
            elif not any(l.enabled for l in g.links):
                reason = "tous les liens désactivés"
            elif g.status == "AllSettingsDisabled":
                reason = "tous les paramètres désactivés"
            else:
                continue
            objs.append(gpo_obj(g, "état", reason, "liée et active ou supprimée", modified=g.modified))
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        guid = q(obj.details["gpo_id"], "guid")
        body = f"""
$Guid = {guid}
$BackupPath = Join-Path $env:ProgramData 'ADSentinel\\GPOBackups'
New-Item -ItemType Directory -Path $BackupPath -Force | Out-Null
Backup-GPO -Guid $Guid -Path $BackupPath -Comment 'AD Sentinel - avant suppression'
# Après validation par le propriétaire de la GPO :
# Remove-GPO -Guid $Guid -Confirm
"""
        return manual_step(self.id, f"Sauvegarder puis supprimer la GPO {obj.name}", obj.details["gpo_id"], body, risk="low",
                           modules=("GroupPolicy",), prerequisites=["Validation du propriétaire de la GPO."],
                           explanation=[{"command": "Backup-GPO", "explanation": "Sauvegarde restaurable avec Restore-GPO."},
                                        {"command": "Remove-GPO -Confirm", "explanation": "Suppression avec confirmation interactive, volontairement non automatisée."}])


@register
class WeakPasswordPolicy(Check):
    id = "ADS-GPO-005"
    title = "Politique de mot de passe du domaine faible"
    category = "gpo"
    severity = "high"
    description = "La politique de mot de passe par défaut (Default Domain Policy) ne respecte pas les recommandations minimales."
    technical_details = ("Évalue : longueur minimale (< seuil « min_password_length »), complexité, chiffrement réversible, verrouillage (seuil 0 = jamais), "
                         "historique (< 12). Cette politique est appliquée par la GPO liée à la racine du domaine sur l'émulateur PDC.")
    risk = "Mots de passe devinables, attaques par pulvérisation (password spraying) sans verrouillage."
    business_risk = "Compromission de comptes utilisateurs à grande échelle."
    detection = "Au moins un paramètre de Get-ADDefaultDomainPasswordPolicy hors recommandation."
    recommendation = ("Modifier la « Default Domain Policy » dans la GPMC (et non Set-ADDefaultDomainPasswordPolicy, qui serait écrasé par la GPO), "
                      "et appliquer des FGPP plus strictes aux comptes privilégiés.")
    references = [REF["password_policy"], REF["fgpp"]]
    requires = ("password_policy",)
    collection_commands = ["Get-ADDefaultDomainPasswordPolicy", "Get-ADFineGrainedPasswordPolicy -Filter *"]
    regression_risk = "Moyen : les nouvelles exigences s'appliquent au prochain changement de mot de passe ; le verrouillage peut gêner les utilisateurs."
    validation_procedure = "Get-ADDefaultDomainPasswordPolicy doit refléter les nouvelles valeurs après réplication."

    def evaluate(self, ctx):
        p = ctx.snapshot.password_policy
        minlen = ctx.settings["min_password_length"]
        issues = []
        if p.min_length is not None and p.min_length < minlen:
            issues.append(("MinPasswordLength", p.min_length, f">= {minlen}"))
        if p.complexity_enabled is False:
            issues.append(("ComplexityEnabled", False, True))
        if p.reversible_encryption:
            issues.append(("ReversibleEncryptionEnabled", True, False))
        if p.lockout_threshold == 0:
            issues.append(("LockoutThreshold", 0, "entre 5 et 10"))
        if p.history_count is not None and p.history_count < 12:
            issues.append(("PasswordHistoryCount", p.history_count, ">= 12"))
        dn = ctx.domain.distinguished_name
        objs = [ObjectFinding(name="Default Domain Policy", object_type="passwordPolicy", distinguished_name=dn,
                              attribute=a, current_value=c, recommended_value=r) for a, c, r in issues]
        sev = "critical" if p.reversible_encryption or (p.min_length is not None and p.min_length < 8) else None
        return CheckOutcome("fail" if objs else "pass", objs, severity_override=sev,
                            evidence={"policy": p.model_dump(), "fine_grained_policies": [f.name for f in ctx.snapshot.fine_grained_policies]})

    def remediation(self, obj, ctx):
        dom = q(ctx.domain_name, "domain")
        body = f"""
# La politique du domaine est portée par la GPO « Default Domain Policy » :
#   GPMC > Default Domain Policy > Configuration ordinateur > Stratégies > Paramètres Windows > Paramètres de sécurité > Stratégies de comptes
# Paramètre concerné : {obj.attribute} (actuel : {obj.current_value} ; recommandé : {obj.recommended_value})
Get-ADDefaultDomainPasswordPolicy -Identity {dom}
# Complément recommandé pour les comptes privilégiés : une FGPP plus stricte, par exemple :
# New-ADFineGrainedPasswordPolicy -Name 'ADS-Admins' -Precedence 10 -MinPasswordLength 16 -ComplexityEnabled $true `
#     -LockoutThreshold 5 -LockoutDuration 00:30:00 -LockoutObservationWindow 00:30:00 -PasswordHistoryCount 24 `
#     -MaxPasswordAge 365.00:00:00 -MinPasswordAge 1.00:00:00 -ReversibleEncryptionEnabled $false
# Add-ADFineGrainedPasswordPolicySubject -Identity 'ADS-Admins' -Subjects 'Domain Admins'
"""
        return manual_step(self.id, f"Renforcer {obj.attribute} dans la Default Domain Policy", ctx.domain_name, body, risk="medium",
                           prerequisites=["Communiquer aux utilisateurs avant tout durcissement.",
                                          "Pour le verrouillage : vérifier la présence d'applications réessayant en boucle des identifiants obsolètes."],
                           explanation=[{"command": "GPMC", "explanation": "Seule la GPO liée au domaine fait foi : une modification directe de l'objet domaine serait écrasée."},
                                        {"command": "New-ADFineGrainedPasswordPolicy", "explanation": "Politique plus stricte ciblant uniquement les groupes d'administration."}])
