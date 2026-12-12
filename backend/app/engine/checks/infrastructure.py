"""F. Infrastructure."""
from __future__ import annotations

import re
from datetime import datetime, timezone

from ...powershell.literals import comment_safe, is_valid, q
from ...powershell.templates import wrap
from ..base import Check, CheckOutcome, ObjectFinding, RemediationStep
from ..registry import register
from . import computer_obj, fmt_days
from ._common import REF, dc_registry_step, disable_account_step, manual_step
from .ldap_auth import HOST_CMD, _hosts, _outcome, dc_obj

# Windows Server end of extended support, by build number (Microsoft Lifecycle)
SERVER_EOS = {
    6001: ("Windows Server 2008", "2020-01-14"), 6002: ("Windows Server 2008", "2020-01-14"),
    7600: ("Windows Server 2008 R2", "2020-01-14"), 7601: ("Windows Server 2008 R2", "2020-01-14"),
    9200: ("Windows Server 2012", "2023-10-10"), 9600: ("Windows Server 2012 R2", "2023-10-10"),
    14393: ("Windows Server 2016", "2027-01-12"), 17763: ("Windows Server 2019", "2029-01-09"),
    20348: ("Windows Server 2022", "2031-10-14"), 26100: ("Windows Server 2025", "2034-11-14"),
}
OBSOLETE_CLIENT = re.compile(r"Windows (XP|Vista|7|8(\.1)?|2000)\b|Windows Server (2000|2003|2008|2012)\b", re.I)
WIN10 = re.compile(r"Windows 10\b", re.I)
WIN10_EOS = datetime(2025, 10, 14, tzinfo=timezone.utc)
FL_ORDER = ["Windows2000", "Windows2003Interim", "Windows2003", "Windows2008", "Windows2008R2", "Windows2012",
            "Windows2012R2", "Windows2016", "Windows2025"]


def build_of(os_version: str | None) -> int | None:
    m = re.search(r"\((\d+)\)", os_version or "")
    return int(m.group(1)) if m else None


@register
class ObsoleteDcOs(Check):
    id = "ADS-INF-001"
    title = "Contrôleurs de domaine sous un système obsolète"
    category = "infrastructure"
    severity = "high"
    description = "Contrôleurs de domaine dont la version de Windows Server est hors support étendu ou le sera dans moins d'un an."
    technical_details = "Version déduite du numéro de build (operatingSystemVersion), comparée au cycle de vie Microsoft (fin du support étendu)."
    risk = "Absence de correctifs de sécurité sur le composant le plus critique du SI."
    business_risk = "Vulnérabilités non corrigeables, non-conformité réglementaire."
    detection = "Fin de support étendu dépassée (CRITIQUE) ou dans moins de 365 jours (ÉLEVÉ) à la date de collecte."
    recommendation = "Promouvoir de nouveaux DC sous une version supportée, transférer les rôles FSMO, rétrograder les anciens."
    references = [REF["lifecycle"]]
    requires = ("domain_controllers",)
    collection_commands = ["Get-ADDomainController -Filter * | Select Name, OperatingSystem, OperatingSystemVersion"]
    regression_risk = "Projet de migration : vérifier les applications dépendant d'un DC précis."
    validation_procedure = "Aucun DC ne doit apparaître hors support à la collecte suivante."

    def evaluate(self, ctx):
        objs, critical = [], False
        for dc in ctx.snapshot.domain_controllers:
            b = build_of(dc.os_version)
            if b not in SERVER_EOS:
                continue
            name, eos = SERVER_EOS[b]
            eos_dt = datetime.fromisoformat(eos).replace(tzinfo=timezone.utc)
            days_left = (eos_dt - ctx.now).days
            if days_left < 365:
                critical |= days_left < 0
                objs.append(dc_obj(dc, "operatingSystem", f"{dc.os} ({dc.os_version})", "Windows Server supporté",
                                   end_of_support=eos, days_left=days_left, product=name))
        return CheckOutcome("fail" if objs else "pass", objs, severity_override="critical" if critical else None)

    def remediation(self, obj, ctx):
        body = """
# Migration d'un contrôleur de domaine (procédure manuelle) :
# 1. Installer un nouveau serveur supporté, le joindre au domaine, puis :
#    Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
#    Install-ADDSDomainController -DomainName <domaine> -InstallDns -Credential (Get-Credential)
# 2. Transférer les rôles FSMO éventuels :
#    Move-ADDirectoryServerOperationMasterRole -Identity <nouveau DC> -OperationMasterRole <rôles>
# 3. Vérifier la réplication : repadmin /replsummary ; dcdiag /v
# 4. Rétrograder l'ancien DC : Uninstall-ADDSDomainController
Get-ADDomainController -Filter * | Select-Object Name, OperatingSystem, OperationMasterRoles
"""
        return manual_step(self.id, f"Remplacer le contrôleur de domaine {obj.name}", obj.name, body, risk="high",
                           prerequisites=["Projet planifié, sauvegarde système d'état récente, réplication saine."],
                           explanation=[{"command": "Install-ADDSDomainController", "explanation": "Promotion d'un nouveau DC supporté."},
                                        {"command": "Move-ADDirectoryServerOperationMasterRole", "explanation": "Transfert des rôles FSMO."},
                                        {"command": "Uninstall-ADDSDomainController", "explanation": "Rétrogradation propre de l'ancien DC."}])


@register
class ObsoleteComputers(Check):
    id = "ADS-INF-002"
    title = "Ordinateurs actifs sous un système non supporté"
    category = "infrastructure"
    severity = "high"
    description = "Comptes ordinateurs activés et récemment connectés dont le système d'exploitation n'est plus supporté."
    technical_details = ("operatingSystem/operatingSystemVersion. Windows 10 hors LTSC est considéré hors support depuis le 14/10/2025 "
                         "(sauf souscription ESU, non détectable depuis l'annuaire). Seuls les comptes connectés depuis moins de « inactive_days » sont retenus.")
    risk = "Postes et serveurs vulnérables exploitables pour un premier accès ou un mouvement latéral."
    business_risk = "Rançongiciel, non-conformité."
    detection = "enabled ET dernière connexion < seuil ET OS correspondant à une version hors support."
    recommendation = "Migrer ou isoler ces systèmes ; supprimer les comptes des machines retirées."
    references = [REF["lifecycle"]]
    requires = ("computers",)
    collection_commands = ["Get-ADComputer -Filter * -Properties operatingSystem, operatingSystemVersion, lastLogonTimestamp"]
    regression_risk = "Projet de migration."
    validation_procedure = "Collecte suivante sans ordinateur actif hors support."

    def evaluate(self, ctx):
        limit = ctx.settings["inactive_days"]
        objs = []
        for c in ctx.snapshot.computers:
            if not c.enabled or c.dn.lower() in ctx.dc_computer_dns:
                continue
            last = ctx.days_since(c.last_logon)
            if last is None or last > limit:
                continue
            os_name = c.os or ""
            if OBSOLETE_CLIENT.search(os_name) or (WIN10.search(os_name) and "LTSC" not in os_name.upper()
                                                   and "LTSB" not in os_name.upper() and ctx.now > WIN10_EOS):
                objs.append(computer_obj(c, "operatingSystem", f"{os_name} {c.os_version or ''}".strip(),
                                         "version supportée", last_logon=fmt_days(last)))
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        dn = q(obj.distinguished_name or "", "dn")
        body = f"""
# Système non supporté : migration ou isolement réseau.
Get-ADComputer -Identity {dn} -Properties operatingSystem, operatingSystemVersion, lastLogonTimestamp |
    Select-Object Name, operatingSystem, operatingSystemVersion, @{{n='LastLogon';e={{[DateTime]::FromFileTime($_.lastLogonTimestamp)}}}}
"""
        return manual_step(self.id, f"Migrer ou isoler {obj.name}", obj.distinguished_name or obj.name, body, risk="medium",
                           prerequisites=["Inventaire applicatif de la machine."],
                           explanation=[{"command": "Get-ADComputer", "explanation": "Confirme l'OS déclaré et l'activité du compte."}])


@register
class FunctionalLevels(Check):
    id = "ADS-INF-003"
    title = "Niveaux fonctionnels du domaine ou de la forêt anciens"
    category = "infrastructure"
    severity = "medium"
    description = "Le niveau fonctionnel est inférieur à Windows Server 2016."
    technical_details = "Les niveaux récents activent des protections (Protected Users côté DC dès 2012 R2, expiration des secrets NTLM des comptes « smartcard required » en 2016, etc.)."
    risk = "Protections de sécurité récentes indisponibles."
    business_risk = "Durcissement limité de l'annuaire."
    detection = "domainMode ou forestMode < Windows2016 ; MOYEN si < 2012 R2, sinon FAIBLE."
    recommendation = "Après retrait des DC anciens : Set-ADDomainMode / Set-ADForestMode."
    references = [REF["lifecycle"]]
    requires = ("domain",)
    collection_commands = ["Get-ADDomain | Select DomainMode", "Get-ADForest | Select ForestMode"]
    regression_risk = "Irréversible dans la plupart des cas ; tous les DC doivent être au niveau cible."
    validation_procedure = "DomainMode et ForestMode ≥ Windows2016."

    def evaluate(self, ctx):
        objs, worst = [], 99
        for attr, value in (("domainMode", ctx.domain.domain_mode), ("forestMode", ctx.domain.forest_mode)):
            if not value:
                continue
            base = value.replace("Domain", "").replace("Forest", "")
            if base in FL_ORDER and FL_ORDER.index(base) < FL_ORDER.index("Windows2016"):
                worst = min(worst, FL_ORDER.index(base))
                objs.append(ObjectFinding(name=ctx.domain_name if attr == "domainMode" else (ctx.domain.forest or ctx.domain_name),
                                          object_type="domain" if attr == "domainMode" else "forest",
                                          distinguished_name=ctx.domain.distinguished_name, attribute=attr,
                                          current_value=value, recommended_value="Windows2016 ou supérieur"))
        if not objs and not ctx.domain.domain_mode:
            return CheckOutcome("not_evaluated", message="Niveaux fonctionnels non collectés.")
        sev = "low" if objs and worst >= FL_ORDER.index("Windows2012R2") else None
        return CheckOutcome("fail" if objs else "pass", objs, severity_override=sev)

    def remediation(self, obj, ctx):
        dom = q(ctx.domain_name, "domain")
        cmd = (f"Set-ADDomainMode -Identity {dom} -DomainMode Windows2016Domain" if obj.object_type == "domain"
               else f"Set-ADForestMode -Identity {q(ctx.domain.forest or ctx.domain_name, 'domain')} -ForestMode Windows2016Forest")
        body = f"""
# Vérifier que TOUS les DC sont en Windows Server 2016 ou plus :
Get-ADDomainController -Filter * | Select-Object Name, OperatingSystem
# Puis (opération en principe irréversible) :
# {cmd}
"""
        return manual_step(self.id, f"Relever le niveau fonctionnel ({obj.attribute})", obj.name, body, risk="medium",
                           prerequisites=["Tous les DC du domaine/de la forêt sous Windows Server 2016 ou plus."],
                           explanation=[{"command": cmd, "explanation": "Relève le niveau fonctionnel ; irréversible au-delà de certains paliers."}])


@register
class TrustSidFiltering(Check):
    id = "ADS-INF-004"
    title = "Relations d'approbation sans filtrage de SID"
    category = "infrastructure"
    severity = "high"
    description = "Approbations sortantes externes sans quarantaine, ou approbations de forêt avec historique de SID autorisé."
    technical_details = ("Le domaine approbateur doit filtrer les SID étrangers (SID filtering). Sans filtrage, un administrateur du domaine approuvé "
                         "peut injecter un SID privilégié du domaine local (sIDHistory) et en prendre le contrôle.")
    risk = "Compromission du domaine local depuis un domaine/forêt approuvé."
    business_risk = "La sécurité de l'annuaire dépend de celle d'un tiers."
    detection = "Direction Outbound/BiDirectional ET ((externe ET SIDFilteringQuarantined = faux) OU (forêt ET SIDFilteringForestAware = vrai))."
    recommendation = "Activer la quarantaine (externe) ou désactiver l'historique de SID (forêt) avec netdom."
    references = [REF["sid_filtering"]]
    requires = ("trusts",)
    collection_commands = ["Get-ADTrust -Filter *"]
    regression_risk = "Moyen : les utilisateurs migrés s'appuyant sur sIDHistory perdront leurs accès."
    validation_procedure = "Get-ADTrust : SIDFilteringQuarantined = vrai (externe) / SIDFilteringForestAware = faux (forêt)."

    def evaluate(self, ctx):
        objs = []
        for t in ctx.snapshot.trusts:
            if t.intra_forest or (t.direction or "").lower() not in ("outbound", "bidirectional"):
                continue
            if t.forest_transitive:
                if t.sid_filtering_forest_aware:
                    objs.append(ObjectFinding(name=t.name, object_type="trust", attribute="SIDFilteringForestAware",
                                              current_value=True, recommended_value=False, details={"kind": "forest", "target": t.target or t.name}))
            elif t.sid_filtering_quarantined is False:
                objs.append(ObjectFinding(name=t.name, object_type="trust", attribute="SIDFilteringQuarantined",
                                          current_value=False, recommended_value=True, details={"kind": "external", "target": t.target or t.name}))
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        local = ctx.domain_name
        target = str(obj.details.get("target"))
        q(local, "domain")
        target_q = q(target, "domain")
        opt = "/quarantine:yes" if obj.details.get("kind") == "external" else "/enablesidhistory:no"
        body = f"""
netdom trust {local} /domain:{target} {opt}
Get-ADTrust -Identity {target_q} | Select-Object Name, Direction, SIDFilteringQuarantined, SIDFilteringForestAware
"""
        return manual_step(self.id, f"Activer le filtrage de SID sur l'approbation {obj.name}", obj.name, body, risk="medium",
                           prerequisites=["Recenser les accès reposant sur sIDHistory au travers de cette approbation."],
                           explanation=[{"command": f"netdom trust ... {opt}", "explanation": "Active le filtrage des SID étrangers côté domaine approbateur."}])


@register
class RecycleBin(Check):
    id = "ADS-INF-005"
    title = "Corbeille Active Directory désactivée"
    category = "infrastructure"
    severity = "low"
    description = "La fonctionnalité optionnelle « Recycle Bin Feature » n'est pas activée sur la forêt."
    technical_details = "Sans corbeille, la restauration d'un objet supprimé (avec ses attributs et appartenances) exige une restauration autoritaire."
    risk = "Perte de données et indisponibilité prolongée après suppression accidentelle ou malveillante."
    business_risk = "Continuité d'activité."
    detection = "Get-ADOptionalFeature 'Recycle Bin Feature' sans EnabledScopes."
    recommendation = "Activer la corbeille AD (opération irréversible, sans impact fonctionnel)."
    references = [REF["recycle_bin"]]
    requires = ("domain",)
    collection_commands = ["Get-ADOptionalFeature -Filter \"Name -eq 'Recycle Bin Feature'\""]
    regression_risk = "Nul fonctionnellement ; opération irréversible."
    validation_procedure = "EnabledScopes non vide."

    def evaluate(self, ctx):
        v = ctx.domain.recycle_bin_enabled
        if v is None:
            return CheckOutcome("not_evaluated", message="État de la corbeille AD non collecté.")
        if v:
            return CheckOutcome("pass")
        return CheckOutcome("fail", [ObjectFinding(name=ctx.domain.forest or ctx.domain_name, object_type="forest",
                                                   attribute="Recycle Bin Feature", current_value="désactivée", recommended_value="activée")])

    def remediation(self, obj, ctx):
        forest = q(ctx.domain.forest or ctx.domain_name, "domain")
        cap = "@((Get-ADOptionalFeature -Server $Server -Identity 'Recycle Bin Feature').EnabledScopes).Count"
        body = f"""
$Forest = {forest}
$ADS.before = {cap}
Enable-ADOptionalFeature -Server $Server -Identity 'Recycle Bin Feature' -Scope ForestOrConfigurationSet -Target $Forest -Confirm:$false
$ADS.after = {cap}
$ADS.compliant = ($ADS.after -gt 0)
"""
        verify = f"""
$ADS.after = {cap}
$ADS.compliant = ($ADS.after -gt 0)
"""
        title = "Activer la corbeille Active Directory"
        return RemediationStep(
            title=title, risk="low", rollback_script=None,
            script=wrap("remediation", self.id, title, obj.name, body),
            verification_script=wrap("verification", self.id, "Verify: " + title, obj.name, verify),
            prerequisites=["Niveau fonctionnel de forêt ≥ Windows Server 2008 R2.", "Membre d'Enterprise Admins.",
                           "Opération IRRÉVERSIBLE (aucun retour arrière possible)."],
            explanation=[{"command": "Enable-ADOptionalFeature 'Recycle Bin Feature'", "explanation": "Active la corbeille pour toute la forêt."}],
            changes=[{"object": obj.name, "attribute": "Recycle Bin Feature", "before": "désactivée", "after": "activée"}])


@register
class SysvolFrs(Check):
    id = "ADS-INF-006"
    title = "SYSVOL répliqué par FRS"
    category = "infrastructure"
    severity = "high"
    description = "La réplication de SYSVOL utilise encore le service FRS, obsolète."
    technical_details = "FRS n'est plus pris en charge et bloque la promotion de DC Windows Server 2019+. État lu via msDFSR-Flags (CN=DFSR-GlobalSettings)."
    risk = "Incohérences de GPO, corruption de SYSVOL, impossibilité de moderniser les DC."
    business_risk = "Stabilité de l'annuaire et des stratégies de sécurité."
    detection = "sysvol_replication = FRS (état de migration DFSR < 3 ou absence de DFSR-GlobalSettings)."
    recommendation = "Migrer vers DFSR avec dfsrmig (états 1 → 2 → 3)."
    references = [REF["frs"]]
    requires = ("domain",)
    collection_commands = ["Get-ADObject 'CN=DFSR-GlobalSettings,CN=System,<domaine>' -Properties msDFSR-Flags"]
    regression_risk = "Moyen : procédure en plusieurs étapes, à suivre scrupuleusement."
    validation_procedure = "dfsrmig /getglobalstate = Eliminated."

    def evaluate(self, ctx):
        mech = ctx.domain.sysvol_replication
        if mech is None:
            return CheckOutcome("not_evaluated", message="Mécanisme de réplication SYSVOL non déterminé.")
        if mech.upper() == "FRS":
            return CheckOutcome("fail", [ObjectFinding(name=ctx.domain_name, object_type="domain", attribute="SYSVOL replication",
                                                       current_value=f"FRS (état DFSR {ctx.domain.dfsr_migration_state})",
                                                       recommended_value="DFSR (état 3 - Eliminated)")])
        return CheckOutcome("pass")

    def remediation(self, obj, ctx):
        body = """
dfsrmig /getglobalstate
# Étapes (attendre la convergence de tous les DC entre chaque état : dfsrmig /getmigrationstate)
# dfsrmig /setglobalstate 1   # Prepared
# dfsrmig /setglobalstate 2   # Redirected
# dfsrmig /setglobalstate 3   # Eliminated (irréversible)
"""
        return manual_step(self.id, "Migrer SYSVOL de FRS vers DFSR", obj.name, body, risk="medium", modules=(),
                           prerequisites=["Réplication AD saine, niveau fonctionnel ≥ 2008.", "Sauvegarde de SYSVOL."],
                           explanation=[{"command": "dfsrmig /setglobalstate <n>", "explanation": "Fait progresser la migration d'un état ; vérifier la convergence avant l'étape suivante."}])


@register
class ReplicationFailures(Check):
    id = "ADS-INF-007"
    title = "Échecs de réplication entre contrôleurs de domaine"
    category = "infrastructure"
    severity = "medium"
    description = "Des partenaires de réplication signalent des échecs consécutifs."
    technical_details = "Get-ADReplicationFailure : échecs persistants = divergence des données (comptes désactivés non propagés, GPO incohérentes, objets persistants)."
    risk = "Une correction de sécurité appliquée sur un DC peut ne pas atteindre les autres."
    business_risk = "Incohérences d'authentification et d'autorisation."
    detection = "Au moins une entrée Get-ADReplicationFailure avec FailureCount > 0."
    recommendation = "Diagnostiquer avec repadmin /showrepl et dcdiag ; corriger DNS, réseau, horloge."
    requires = ("replication",)
    collection_commands = ["Get-ADReplicationFailure -Target <domaine> -Scope Domain"]
    regression_risk = "Nul (diagnostic)."
    validation_procedure = "repadmin /replsummary sans erreur."

    def evaluate(self, ctx):
        objs = [ObjectFinding(name=f.server, object_type="domainController", attribute="replication",
                              current_value=f"{f.failure_count} échec(s), erreur {f.last_error}", recommended_value="0 échec",
                              details={"partner": f.partner, "first_failure": f.first_failure})
                for f in ctx.snapshot.replication_failures if (f.failure_count or 0) > 0]
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        name = obj.name if is_valid(obj.name, "hostname") else "<DC>"
        host = q(name, "hostname") if name != "<DC>" else "'<DC>'"
        body = f"""
repadmin /showrepl {name}
repadmin /replsummary
dcdiag /s:{name} /test:replications /v
Get-ADReplicationPartnerMetadata -Target {host} | Select-Object Partner, LastReplicationResult, LastReplicationSuccess
"""
        return manual_step(self.id, f"Diagnostiquer la réplication de {obj.name}", obj.name, body, risk="low",
                           prerequisites=[], explanation=[{"command": "repadmin / dcdiag", "explanation": "Outils Microsoft de diagnostic de réplication."}])


@register
class DcPatchAge(Check):
    id = "ADS-INF-008"
    title = "Contrôleurs de domaine non mis à jour"
    category = "infrastructure"
    severity = "high"
    description = "Le dernier correctif installé sur un DC date de plus de « dc_patch_max_age_days » jours."
    technical_details = "Basé sur Get-HotFix (Win32_QuickFixEngineering) : reflète les mises à jour cumulatives installées via CBS. Une absence de date est traitée comme non évaluable."
    risk = "Vulnérabilités connues exploitables (ex. ZeroLogon, noPac, PrintNightmare)."
    business_risk = "Compromission du domaine par une vulnérabilité publique."
    detection = "InstalledOn du correctif le plus récent antérieur au seuil."
    recommendation = "Appliquer la dernière mise à jour cumulative mensuelle sur tous les DC."
    requires = ("domain_controllers",)
    collection_commands = [HOST_CMD]
    regression_risk = "Faible ; redémarrage requis, à échelonner entre DC."
    validation_procedure = "Get-HotFix : correctif de moins de 30 jours."

    def evaluate(self, ctx):
        limit = ctx.settings["dc_patch_max_age_days"]
        objs, evaluated, unknown = [], 0, []
        for dc in ctx.snapshot.domain_controllers:
            hf = dc.host.last_hotfix if dc.host and dc.host.reachable else None
            if hf is None or hf.installed_on is None:
                unknown.append(dc.name)
                continue
            evaluated += 1
            age = ctx.days_since(hf.installed_on)
            if age is not None and age > limit:
                objs.append(dc_obj(dc, "dernier correctif", f"{hf.id} ({fmt_days(age)})", f"< {limit} jours"))
        if not evaluated:
            return CheckOutcome("not_evaluated", message="Aucune information de correctif collectée.", evidence={"unreachable_dcs": unknown})
        return CheckOutcome("fail" if objs else "pass", objs,
                            message=f"Non évalués : {', '.join(unknown)}" if unknown else None)

    def remediation(self, obj, ctx):
        host = q(str(obj.details.get("hostname") or obj.name), "hostname")
        body = f"""
Get-HotFix -ComputerName {host} | Sort-Object InstalledOn -Descending | Select-Object -First 5
# Appliquer la dernière mise à jour cumulative (WSUS / Windows Update / outil de gestion des correctifs), un DC à la fois.
"""
        return manual_step(self.id, f"Mettre à jour {obj.name}", obj.name, body, risk="low", modules=(),
                           prerequisites=["Au moins un autre DC opérationnel par site pendant le redémarrage."],
                           explanation=[{"command": "Get-HotFix", "explanation": "Liste les derniers correctifs installés."}])


@register
class LapsMissing(Check):
    id = "ADS-INF-009"
    title = "Ordinateurs sans gestion LAPS du mot de passe administrateur local"
    category = "infrastructure"
    severity = "high"
    description = "Ordinateurs Windows actifs (hors DC) sans mot de passe LAPS (Windows LAPS ou LAPS historique)."
    technical_details = ("Détection par la présence de ms-Mcs-AdmPwdExpirationTime ou msLAPS-PasswordExpirationTime (attributs non confidentiels). "
                         "Sans LAPS, le mot de passe administrateur local est souvent identique sur tout le parc.")
    risk = "Mouvement latéral généralisé par réutilisation du compte administrateur local (pass-the-hash)."
    business_risk = "Propagation rapide d'une compromission à l'ensemble du parc."
    detection = "Schéma LAPS présent ou absent ; ordinateur Windows activé, connecté depuis < seuil, sans attribut d'expiration LAPS."
    recommendation = "Déployer Windows LAPS (intégré depuis avril 2023) : schéma, permissions d'OU, GPO."
    references = [REF["laps"]]
    requires = ("computers",)
    collection_commands = ["Get-ADComputer -Filter * -Properties ms-Mcs-AdmPwdExpirationTime, msLAPS-PasswordExpirationTime"]
    regression_risk = "Faible ; prévoir la procédure de récupération du mot de passe (Get-LapsADPassword)."
    validation_procedure = "msLAPS-PasswordExpirationTime renseigné sur les ordinateurs concernés."

    def evaluate(self, ctx):
        d = ctx.domain
        if d.laps_legacy_schema is None and d.laps_windows_schema is None:
            return CheckOutcome("not_evaluated", message="Présence du schéma LAPS non déterminée.")
        limit = ctx.settings["inactive_days"]
        objs = []
        for c in ctx.snapshot.computers:
            if not c.enabled or c.dn.lower() in ctx.dc_computer_dns or "windows" not in (c.os or "").lower():
                continue
            last = ctx.days_since(c.last_logon)
            if last is None or last > limit:
                continue
            if not (c.laps_legacy or c.laps_windows):
                objs.append(computer_obj(c, "msLAPS-PasswordExpirationTime", "absent", "géré par Windows LAPS"))
        return CheckOutcome("fail" if objs else "pass", objs,
                            evidence={"laps_legacy_schema": d.laps_legacy_schema, "laps_windows_schema": d.laps_windows_schema})

    def remediation(self, obj, ctx):
        ou = (obj.distinguished_name or "").split(",", 1)[-1]
        ou_q = q(ou, "dn") if ou else "'<OU>'"
        body = f"""
Import-Module LAPS
# 1. Extension du schéma (une seule fois, Schema Admins) :
# Update-LapsADSchema
# 2. Autoriser les ordinateurs de l'OU à mettre à jour leur mot de passe :
# Set-LapsADComputerSelfPermission -Identity {ou_q}
# 3. GPO : Configuration ordinateur > Modèles d'administration > Système > LAPS > « Configurer le répertoire de sauvegarde des mots de passe » = Active Directory
Find-LapsADExtendedRights -Identity {ou_q}
"""
        return manual_step(self.id, f"Déployer Windows LAPS sur l'OU de {obj.name}", ou or obj.name, body, risk="low",
                           modules=("ActiveDirectory", "LAPS"),
                           prerequisites=["Postes sous Windows 10/11 ou Server 2019+ à jour (avril 2023 ou ultérieur)."],
                           explanation=[{"command": "Update-LapsADSchema", "explanation": "Ajoute les attributs Windows LAPS au schéma."},
                                        {"command": "Set-LapsADComputerSelfPermission", "explanation": "Autorise les ordinateurs à écrire leur mot de passe."},
                                        {"command": "Find-LapsADExtendedRights", "explanation": "Vérifie qui peut lire les mots de passe sur l'OU."}])


@register
class InsecureDnsUpdates(Check):
    id = "ADS-INF-010"
    title = "Zones DNS acceptant les mises à jour dynamiques non sécurisées"
    category = "infrastructure"
    severity = "high"
    description = "Des zones DNS hébergées par les DC autorisent les mises à jour dynamiques non authentifiées."
    technical_details = "DynamicUpdate = NonsecureAndSecure : n'importe quel hôte peut créer ou écraser des enregistrements (usurpation, interception, relais)."
    risk = "Détournement de noms (WPAD, serveurs) et interception d'authentifications."
    business_risk = "Interception de trafic, compromission d'identifiants."
    detection = "Get-DnsServerZone : DynamicUpdate = NonsecureAndSecure (hors zones de résolution inverse non intégrées)."
    recommendation = "Passer les zones intégrées AD en « Secure » uniquement."
    references = [REF["dns_secure"]]
    requires = ("dns",)
    collection_commands = ["Get-DnsServerZone -ComputerName <DC>"]
    regression_risk = "Faible pour les machines du domaine ; les hôtes hors domaine ne pourront plus s'enregistrer (prévoir DHCP avec identifiants)."
    validation_procedure = "DynamicUpdate = Secure."

    def evaluate(self, ctx):
        objs = [ObjectFinding(name=z.name, object_type="dnsZone", attribute="DynamicUpdate", current_value=z.dynamic_update,
                              recommended_value="Secure", details={"server": z.server, "ds_integrated": z.is_ds_integrated})
                for z in ctx.snapshot.dns_zones if (z.dynamic_update or "").lower() == "nonsecureandsecure"]
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        server = q(str(obj.details.get("server")), "hostname")
        zone = q(obj.name, "zone")
        if not obj.details.get("ds_integrated"):
            body = f"Get-DnsServerZone -ComputerName {server} -Name {zone}\n# Zone non intégrée AD : « Secure » nécessite une zone intégrée AD (ConvertTo-DnsServerPrimaryZone -ReplicationScope Domain)."
            return manual_step(self.id, f"Sécuriser la zone DNS {obj.name}", obj.name, body, risk="medium", modules=("DnsServer",),
                               prerequisites=["Conversion préalable en zone intégrée AD."], explanation=[])
        cap = "(Get-DnsServerZone -ComputerName $Target -Name $Zone).DynamicUpdate.ToString()"
        body = f"""
$Target = {server}
$Zone = {zone}
$ADS.before = {cap}
Set-DnsServerPrimaryZone -ComputerName $Target -Name $Zone -DynamicUpdate Secure
$ADS.after = {cap}
$ADS.compliant = ($ADS.after -eq 'Secure')
"""
        rollback = f"""
$Target = {server}
$Zone = {zone}
Set-DnsServerPrimaryZone -ComputerName $Target -Name $Zone -DynamicUpdate NonsecureAndSecure
$ADS.after = {cap}
$ADS.compliant = $true
"""
        verify = f"""
$Target = {server}
$Zone = {zone}
$ADS.after = {cap}
$ADS.compliant = ($ADS.after -eq 'Secure')
"""
        title = f"Exiger les mises à jour DNS sécurisées sur la zone {obj.name}"
        return RemediationStep(
            title=title, risk="medium",
            script=wrap("remediation", self.id, title, obj.name, body, modules=("DnsServer",), pin_server=False),
            rollback_script=wrap("rollback", self.id, "Rollback: " + title, obj.name, rollback, modules=("DnsServer",), pin_server=False),
            verification_script=wrap("verification", self.id, "Verify: " + title, obj.name, verify, modules=("DnsServer",), pin_server=False),
            prerequisites=["Vérifier les enregistrements dynamiques d'hôtes non joints au domaine (imprimantes, Linux, DHCP)."],
            explanation=[{"command": "Set-DnsServerPrimaryZone -DynamicUpdate Secure", "explanation": "Seuls les clients authentifiés Kerberos peuvent mettre à jour leurs enregistrements."}],
            changes=[{"object": obj.name, "attribute": "DynamicUpdate", "before": obj.current_value, "after": "Secure"}])


@register
class SubnetsWithoutSite(Check):
    id = "ADS-INF-011"
    title = "Sous-réseaux AD non associés à un site"
    category = "infrastructure"
    severity = "low"
    description = "Des objets sous-réseau ne sont rattachés à aucun site."
    technical_details = "Les clients de ces sous-réseaux sont associés à un site arbitraire : authentification vers des DC distants, GPO lentes, localisation DC incorrecte."
    risk = "Disponibilité et performance de l'authentification ; journaux NETLOGON pollués (événement 5807)."
    business_risk = "Dégradation de service."
    detection = "Sous-réseau dont siteObject est vide."
    recommendation = "Associer chaque sous-réseau au site physique correspondant."
    requires = ("sites",)
    collection_commands = ["Get-ADReplicationSubnet -Filter * -Properties Site"]
    regression_risk = "Faible."
    validation_procedure = "Get-ADReplicationSubnet : propriété Site renseignée."

    def evaluate(self, ctx):
        objs = [ObjectFinding(name=s.name, object_type="subnet", attribute="siteObject", current_value="(aucun)",
                              recommended_value="site physique correspondant") for s in ctx.snapshot.subnets if not s.site]
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        subnet = q(obj.name, "subnet")
        body = f"""
Get-ADReplicationSite -Filter * | Select-Object Name
# Set-ADReplicationSubnet -Identity {subnet} -Site '<NomDuSite>'
"""
        return manual_step(self.id, f"Associer le sous-réseau {obj.name} à un site", obj.name, body, risk="low",
                           prerequisites=["Connaître la localisation physique du sous-réseau."],
                           explanation=[{"command": "Set-ADReplicationSubnet -Site", "explanation": "Rattache le sous-réseau au site choisi."}])


# --------------------------------------------------------------------------- stale computer objects
COMPUTER_CMD = "Get-ADComputer -Filter * -Properties userAccountControl,lastLogonTimestamp,pwdLastSet,operatingSystem"
DC_PASSWORD_MAX_AGE_DAYS = 45   # a DC changes its machine password every 30 days by default
DC_INACTIVE_DAYS = 45


def _is_dc_computer(ctx, c) -> bool:
    return c.dn.lower() in ctx.dc_computer_dns


def is_service_computer(c) -> bool:
    """Computer objects that never log on by design (Seamless SSO account): excluded from inactivity checks."""
    return c.name.lower() in ("azureadssoacc", "azureadsso")


def is_cluster_object(c) -> bool:
    """Cluster name / virtual computer objects carry an MSClusterVirtualServer SPN (Microsoft: never judge them by lastLogonTimestamp)."""
    return any(s.lower().startswith("msclustervirtualserver/") for s in c.spns)


@register
class InactiveComputers(Check):
    id = "ADS-INF-012"
    title = "Comptes ordinateurs actifs inutilisés"
    category = "infrastructure"
    severity = "low"
    description = "Comptes ordinateurs activés (hors DC) sans connexion au domaine depuis plus de « inactive_days » jours."
    technical_details = ("lastLogonTimestamp (précision ± 14 jours). Un ordinateur membre se connecte au domaine au démarrage et "
                         "renouvelle son mot de passe tous les 30 jours : une longue inactivité indique une machine retirée.")
    risk = "Comptes machine réutilisables (mot de passe ancien), délégations et ACL obsolètes, inventaire faussé."
    business_risk = "Hygiène de l'annuaire, surface d'attaque inutile."
    detection = "Ordinateur activé, non DC, lastLogonTimestamp antérieur au seuil (ou jamais connecté)."
    recommendation = "Désactiver les comptes, les déplacer en OU de quarantaine, puis les supprimer après un délai de grâce."
    references = [{"title": "Stale computer accounts - Active Directory hygiene (Microsoft Learn)",
                   "url": "https://learn.microsoft.com/services-hub/unified/health/remediation-steps-ad/regularly-check-for-and-remove-inactive-user-accounts-in-active-directory"}]
    requires = ("computers",)
    collection_commands = [COMPUTER_CMD]
    prerequisites = ["Vérifier dans l'inventaire (CMDB, console de gestion de parc) que la machine est retirée."]
    regression_risk = "Faible : une machine encore utilisée ne pourra plus s'authentifier (réactivation immédiate possible)."
    validation_procedure = "Le bit ACCOUNTDISABLE (0x2) est positionné."

    def evaluate(self, ctx):
        limit = ctx.settings["inactive_days"]
        objs = []
        for c in ctx.snapshot.computers:
            if not c.enabled or _is_dc_computer(ctx, c) or is_cluster_object(c) or is_service_computer(c):
                continue
            last = ctx.days_since(c.last_logon)
            if last is None or last > limit:
                objs.append(computer_obj(c, "lastLogonTimestamp", c.last_logon or "jamais", f"connexion < {limit} jours ou compte désactivé",
                                         inactive_for=fmt_days(last)))
        return CheckOutcome("fail" if objs else "pass", objs, evidence={"threshold_days": limit})

    def remediation(self, obj, ctx):
        return disable_account_step(self.id, obj, risk="low", prerequisites=list(self.prerequisites),
                                    why="Désactive le compte ordinateur : la machine ne peut plus s'authentifier au domaine (réversible).")


@register
class StaleComputerPasswords(Check):
    id = "ADS-INF-013"
    title = "Ordinateurs actifs ne renouvelant plus leur mot de passe machine"
    category = "infrastructure"
    severity = "low"
    description = ("Ordinateurs connectés récemment dont le mot de passe machine n'a pas changé depuis "
                   "« computer_password_max_age_days » jours (renouvellement automatique tous les 30 jours par défaut).")
    technical_details = ("Un mot de passe machine figé résulte en général de la stratégie « Membre de domaine : désactiver les modifications "
                         "de mot de passe du compte ordinateur », d'une image clonée ou d'un appareil non Windows. Le secret ne change plus : "
                         "un hash volé reste exploitable (silver ticket) indéfiniment.")
    risk = "Réutilisation durable d'un secret machine volé (tickets de service forgés, accès au poste)."
    business_risk = "Persistance d'un attaquant sur les serveurs et postes concernés."
    detection = "Ordinateur activé, non DC, connecté depuis moins de « inactive_days » jours, pwdLastSet antérieur au seuil."
    recommendation = ("Rechercher la GPO DisablePasswordChange ou l'origine du blocage, puis forcer le renouvellement sur la machine "
                      "(Reset-ComputerMachinePassword).")
    references = [{"title": "Domain member: Maximum machine account password age (Microsoft Learn)",
                   "url": "https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/domain-member-maximum-machine-account-password-age"}]
    requires = ("computers",)
    collection_commands = [COMPUTER_CMD]
    regression_risk = "Faible : le renouvellement est transparent pour une machine Windows membre."
    validation_procedure = "pwdLastSet récent sur le compte ordinateur."

    def evaluate(self, ctx):
        limit, active = ctx.settings["computer_password_max_age_days"], ctx.settings["inactive_days"]
        objs = []
        for c in ctx.snapshot.computers:
            if not c.enabled or _is_dc_computer(ctx, c) or is_cluster_object(c) or is_service_computer(c):
                continue
            last, age = ctx.days_since(c.last_logon), ctx.days_since(c.pwd_last_set)
            if last is not None and last <= active and age is not None and age > limit:
                objs.append(computer_obj(c, "pwdLastSet", c.pwd_last_set, f"< {limit} jours", password_age=fmt_days(age)))
        return CheckOutcome("fail" if objs else "pass", objs, evidence={"threshold_days": limit})

    def remediation(self, obj, ctx):
        host = obj.name
        body = f"""
# Sur la machine {comment_safe(obj.name)} (session administrateur local) :
# 1. Vérifier qu'aucune stratégie ne bloque le renouvellement (valeur attendue : 0 ou absente)
Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters' -Name DisablePasswordChange -ErrorAction SilentlyContinue
# 2. Forcer le renouvellement du mot de passe machine
Reset-ComputerMachinePassword
"""
        return manual_step(self.id, f"Renouveler le mot de passe machine de {host}", obj.distinguished_name or obj.name, body,
                           risk="low", modules=(),
                           prerequisites=["Exécuter sur la machine concernée, avec un compte administrateur local, DC joignable."],
                           explanation=[{"command": "Get-ItemProperty ... DisablePasswordChange", "explanation": "Détecte le blocage par stratégie."},
                                        {"command": "Reset-ComputerMachinePassword", "explanation": "Change immédiatement le secret partagé avec le domaine."}])


@register
class StaleDcPasswords(Check):
    id = "ADS-INF-014"
    title = "Contrôleurs de domaine ne renouvelant plus leur mot de passe machine"
    category = "infrastructure"
    severity = "medium"
    description = f"Comptes de DC dont le mot de passe machine n'a pas changé depuis plus de {DC_PASSWORD_MAX_AGE_DAYS} jours."
    technical_details = ("Un DC renouvelle son mot de passe tous les 30 jours. Au-delà de 45 jours, le renouvellement est bloqué "
                         "(stratégie, réplication en échec, DC restauré) : le hash du compte DC reste valide, ce qui permet de forger "
                         "des tickets de service pour ce DC.")
    risk = "Persistance via le secret d'un DC (silver ticket sur LDAP/CIFS du DC, DCSync)."
    business_risk = "Compromission durable du domaine."
    detection = f"Compte de DC activé avec pwdLastSet antérieur à {DC_PASSWORD_MAX_AGE_DAYS} jours."
    recommendation = "Rechercher la cause (réplication, DisablePasswordChange, RefusePasswordChange) puis forcer le renouvellement sur le DC."
    references = [{"title": "Machine account password process (Microsoft Learn)",
                   "url": "https://learn.microsoft.com/troubleshoot/windows-server/windows-security/machine-account-password-process"}]
    requires = ("computers",)
    collection_commands = [COMPUTER_CMD]
    regression_risk = "Faible."
    validation_procedure = "pwdLastSet du compte DC inférieur à 30 jours après correction."

    def evaluate(self, ctx):
        objs = []
        for c in ctx.snapshot.computers:
            if c.enabled and _is_dc_computer(ctx, c):
                age = ctx.days_since(c.pwd_last_set)
                if age is not None and age > DC_PASSWORD_MAX_AGE_DAYS:
                    objs.append(computer_obj(c, "pwdLastSet", c.pwd_last_set, f"< {DC_PASSWORD_MAX_AGE_DAYS} jours", password_age=fmt_days(age)))
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        body = f"""
# Sur le DC {comment_safe(obj.name)} :
Get-ADReplicationPartnerMetadata -Target $env:COMPUTERNAME | Select-Object Partner, LastReplicationSuccess, LastReplicationResult
Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters' -Name DisablePasswordChange -ErrorAction SilentlyContinue
# Si la réplication est saine, forcer le renouvellement en désignant un autre DC :
# Reset-ComputerMachinePassword -Server <autre DC>
"""
        return manual_step(self.id, f"Rétablir le renouvellement du mot de passe du DC {obj.name}", obj.distinguished_name or obj.name, body,
                           risk="medium", prerequisites=["Réplication fonctionnelle avec au moins un autre DC."],
                           explanation=[{"command": "Get-ADReplicationPartnerMetadata", "explanation": "Vérifie l'état de la réplication du DC."},
                                        {"command": "Reset-ComputerMachinePassword -Server <autre DC> (commenté)", "explanation": "Renouvellement à lancer après diagnostic."}])


@register
class InactiveDcObjects(Check):
    id = "ADS-INF-015"
    title = "Objets de contrôleurs de domaine inactifs"
    category = "infrastructure"
    severity = "medium"
    description = f"Comptes de DC (SERVER_TRUST_ACCOUNT) sans connexion depuis plus de {DC_INACTIVE_DAYS} jours."
    technical_details = ("Un DC actif met à jour lastLogonTimestamp en continu. Un objet DC inactif correspond en général à un DC retiré sans "
                         "nettoyage des métadonnées : il conserve ses droits de réplication et peut perturber la réplication et le DNS.")
    risk = "Réplication en erreur, objets Tier 0 orphelins (compte machine DC réactivable)."
    business_risk = "Disponibilité et intégrité de l'annuaire."
    detection = f"Ordinateur DC (UAC 0x2000 ou groupe principal 516/521) avec lastLogonTimestamp antérieur à {DC_INACTIVE_DAYS} jours."
    recommendation = "Vérifier que le DC est définitivement retiré, puis nettoyer ses métadonnées (ntdsutil / Utilisateurs et ordinateurs AD)."
    references = [{"title": "Clean up AD DS server metadata (Microsoft Learn)",
                   "url": "https://learn.microsoft.com/windows-server/identity/ad-ds/deploy/ad-ds-metadata-cleanup"}]
    requires = ("computers",)
    collection_commands = [COMPUTER_CMD]
    regression_risk = "Élevé si le DC est en réalité en service (erreur de lastLogonTimestamp improbable mais à vérifier)."
    validation_procedure = "Le DC n'apparaît plus dans Get-ADDomainController ni parmi les comptes ordinateurs."

    def evaluate(self, ctx):
        objs = []
        for c in ctx.snapshot.computers:
            if c.enabled and _is_dc_computer(ctx, c):
                last = ctx.days_since(c.last_logon)
                if last is None or last > DC_INACTIVE_DAYS:
                    objs.append(computer_obj(c, "lastLogonTimestamp", c.last_logon or "jamais", f"< {DC_INACTIVE_DAYS} jours",
                                             inactive_for=fmt_days(last)))
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        body = f"""
# Confirmer que le DC {comment_safe(obj.name)} est hors service :
Get-ADDomainController -Filter * | Select-Object Name, HostName, Site, IsGlobalCatalog
Test-Connection -ComputerName {q(obj.name, 'hostname')} -Count 2 -ErrorAction SilentlyContinue
# Nettoyage des métadonnées (opération irréversible) : Utilisateurs et ordinateurs AD > supprimer l'objet DC,
# ou ntdsutil "metadata cleanup", puis supprimer l'objet serveur dans Sites et services.
"""
        return manual_step(self.id, f"Nettoyer les métadonnées du DC retiré {obj.name}", obj.distinguished_name or obj.name, body,
                           risk="high", prerequisites=["Rôles FSMO et catalogue global transférés ailleurs.", "Sauvegarde système de l'annuaire récente."],
                           explanation=[{"command": "Get-ADDomainController / Test-Connection", "explanation": "Vérifie que le DC n'est plus en service."}])


@register
class SingleDomainController(Check):
    id = "ADS-INF-016"
    title = "Un seul contrôleur de domaine inscriptible"
    category = "infrastructure"
    severity = "medium"
    description = "Le domaine ne dispose que d'un contrôleur de domaine inscriptible (les RODC ne comptent pas)."
    technical_details = "Sans second DC, aucune redondance : la perte du DC arrête l'authentification, et la restauration dépend entièrement des sauvegardes."
    risk = "Indisponibilité totale de l'annuaire en cas de panne, de rançongiciel ou de corruption."
    business_risk = "Arrêt de l'activité (authentification, GPO, DNS)."
    detection = "Un seul contrôleur de domaine non RODC retourné par Get-ADDomainController."
    recommendation = "Promouvoir au moins un second DC (idéalement sur un autre hôte physique ou site)."
    references = [{"title": "Install a replica Windows Server domain controller (Microsoft Learn)",
                   "url": "https://learn.microsoft.com/windows-server/identity/ad-ds/deploy/install-a-replica-windows-server-2012-domain-controller-in-an-existing-domain--level-200-"}]
    requires = ("domain_controllers",)
    collection_commands = ["Get-ADDomainController -Filter *"]
    regression_risk = "Aucun."
    validation_procedure = "Au moins deux DC retournés par Get-ADDomainController -Filter *."

    def evaluate(self, ctx):
        dcs = [dc for dc in ctx.snapshot.domain_controllers if not dc.is_read_only]
        if len(dcs) == 1:
            dc = dcs[0]
            return CheckOutcome("fail", [ObjectFinding(name=ctx.domain_name, object_type="domain", distinguished_name=ctx.domain.distinguished_name,
                                                       attribute="nombre de contrôleurs de domaine", current_value=1, recommended_value="≥ 2",
                                                       details={"dc": dc.hostname})])
        return CheckOutcome("pass", evidence={"writable_domain_controllers": len(dcs)})

    def remediation(self, obj, ctx):
        dom = q(ctx.domain_name, "domain")
        body = f"""
# Sur un serveur membre destiné à devenir DC (après installation du rôle) :
Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools
Install-ADDSDomainController -DomainName {dom} -InstallDns -Credential (Get-Credential)
"""
        return manual_step(self.id, "Promouvoir un second contrôleur de domaine", ctx.domain_name, body, risk="medium", modules=(),
                           prerequisites=["Serveur dédié, à jour, sur un hôte distinct du DC existant."],
                           explanation=[{"command": "Install-ADDSDomainController", "explanation": "Ajoute un DC réplica au domaine existant."}])


# --------------------------------------------------------------------------- trusts
TRUST_CMD = "Get-ADTrust -Filter * -Properties whenChanged, msDS-SupportedEncryptionTypes"
TRUST_ENABLE_TGT_DELEGATION = 0x800   # TRUST_ATTRIBUTE_CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION (MS-ADTS trustAttributes)
TRUST_INACTIVE_DAYS = 90              # the trust password rotates every 30 days


def _trust_obj(t, attribute, current, recommended, **details) -> ObjectFinding:
    return ObjectFinding(name=t.name, object_type="trust", attribute=attribute, current_value=current, recommended_value=recommended,
                         details={"target": t.target or t.name, "direction": t.direction, "trust_type": t.trust_type, **details})


def _external_trusts(ctx):
    return [t for t in ctx.snapshot.trusts if not t.intra_forest]


@register
class DownlevelTrusts(Check):
    id = "ADS-INF-017"
    title = "Approbations de niveau inférieur (Windows NT)"
    category = "infrastructure"
    severity = "medium"
    description = "Relations d'approbation de type « Downlevel » (domaine NT4 ou approbation créée en mode NetBIOS)."
    technical_details = "Une approbation Downlevel s'appuie sur NTLM et NetBIOS : ni Kerberos, ni AES, ni authentification sélective moderne."
    risk = "Authentification NTLM relayable au travers de l'approbation, chiffrement faible."
    business_risk = "La sécurité du domaine dépend d'un environnement obsolète."
    detection = "TrustType = Downlevel."
    recommendation = "Supprimer l'approbation si elle est inutile, ou la recréer en approbation Uplevel (DNS) vers un domaine supporté."
    references = [REF["sid_filtering"]]
    requires = ("trusts",)
    collection_commands = [TRUST_CMD]
    regression_risk = "Moyen : accès inter-domaines interrompus le temps de recréer l'approbation."
    validation_procedure = "Aucune approbation de type Downlevel."

    def evaluate(self, ctx):
        objs = [_trust_obj(t, "TrustType", t.trust_type, "Uplevel") for t in ctx.snapshot.trusts if (t.trust_type or "").lower() == "downlevel"]
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        target = q(str(obj.details["target"]), "domain")
        body = f"""
Get-ADTrust -Identity {target} | Select-Object Name, Direction, TrustType, TrustAttributes
# Vérifier l'usage de l'approbation, puis la supprimer (Domaines et approbations AD) ou la recréer en mode DNS (Uplevel) :
# netdom trust <domaine local> /domain:<domaine distant> /remove
"""
        return manual_step(self.id, f"Supprimer ou recréer l'approbation {obj.name}", obj.name, body, risk="medium",
                           prerequisites=["Recenser les accès qui transitent par cette approbation."],
                           explanation=[{"command": "Get-ADTrust", "explanation": "Affiche les caractéristiques de l'approbation avant décision."}])


@register
class TrustTgtDelegation(Check):
    id = "ADS-INF-018"
    title = "Approbation autorisant la délégation de TGT"
    category = "infrastructure"
    severity = "high"
    description = "Approbation inter-organisations portant l'attribut TRUST_ATTRIBUTE_CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION (0x800)."
    technical_details = ("Depuis les mises à jour de 2019 (KB4490425), la délégation de TGT au travers d'une approbation de forêt est bloquée par défaut. "
                         "Le bit 0x800 la réautorise : un serveur à délégation non contrainte de l'autre forêt reçoit les TGT des utilisateurs locaux.")
    risk = "Vol de TGT d'administrateurs locaux par un serveur compromis de la forêt approuvée (coercition + délégation non contrainte)."
    business_risk = "Compromission du domaine depuis une forêt tierce."
    detection = "Approbation hors forêt avec trustAttributes & 0x800 ≠ 0."
    recommendation = "Désactiver la délégation de TGT sur l'approbation (netdom trust ... /EnableTGTDelegation:No)."
    references = [{"title": "MS-ADTS trustAttributes (Microsoft Learn)",
                   "url": "https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/e9a2d23c-c31e-4a6f-88a0-6646fdb51a3c"}]
    requires = ("trusts",)
    collection_commands = [TRUST_CMD]
    regression_risk = "Moyen : les applications inter-forêts reposant sur la délégation non contrainte cesseront de fonctionner (passer à la délégation contrainte/RBCD)."
    validation_procedure = "trustAttributes & 0x800 = 0."

    def evaluate(self, ctx):
        objs = [_trust_obj(t, "trustAttributes", f"0x{t.trust_attributes:X} (ENABLE_TGT_DELEGATION)", "bit 0x800 absent",
                           trust_attributes=t.trust_attributes)
                for t in _external_trusts(ctx) if t.trust_attributes is not None and t.trust_attributes & TRUST_ENABLE_TGT_DELEGATION]
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        q(ctx.domain_name, "domain")
        target = str(obj.details["target"])
        target_q = q(target, "domain")
        body = f"""
netdom trust {ctx.domain_name} /domain:{target} /EnableTGTDelegation:No
Get-ADTrust -Identity {target_q} -Properties trustAttributes | Select-Object Name, trustAttributes
"""
        return manual_step(self.id, f"Désactiver la délégation de TGT sur l'approbation {obj.name}", obj.name, body, risk="medium",
                           prerequisites=["Identifier les applications inter-forêts utilisant la délégation non contrainte."],
                           explanation=[{"command": "netdom trust ... /EnableTGTDelegation:No", "explanation": "Retire l'autorisation de délégation des TGT au travers de l'approbation."}])


@register
class TrustWithoutAes(Check):
    id = "ADS-INF-019"
    title = "Approbations n'utilisant pas AES"
    category = "infrastructure"
    severity = "medium"
    description = "Approbations externes ou de forêt dont l'objet n'annonce pas la prise en charge d'AES (RC4 par défaut)."
    technical_details = ("msDS-SupportedEncryptionTypes de l'objet d'approbation (TDO) : sans les bits AES128 (0x8) / AES256 (0x10), "
                         "les tickets de référence inter-domaines sont chiffrés en RC4 (clé dérivée d'un secret partagé ancien).")
    risk = "Tickets inter-domaines en RC4, plus exposés au cassage et aux attaques de forge."
    business_risk = "Affaiblissement de la sécurité des échanges avec les domaines partenaires."
    detection = "Approbation hors forêt avec msDS-SupportedEncryptionTypes absent ou sans bit 0x8/0x10."
    recommendation = "Activer « L'autre domaine prend en charge le chiffrement AES Kerberos » des deux côtés de l'approbation."
    references = [{"title": "Kerberos encryption types for trusts (Microsoft Learn)",
                   "url": "https://learn.microsoft.com/troubleshoot/windows-server/windows-security/unsupported-etype-error-accessing-trusted-domain"}]
    requires = ("trusts",)
    collection_commands = [TRUST_CMD]
    regression_risk = "Faible si les DC des deux côtés sont au moins Windows Server 2008."
    validation_procedure = "msDS-SupportedEncryptionTypes du TDO contient 0x18."

    def evaluate(self, ctx):
        objs, unknown = [], []
        for t in _external_trusts(ctx):
            if "supported_enc_types" not in t.model_fields_set:
                unknown.append(t.name)  # snapshot from an older collector
                continue
            v = t.supported_enc_types
            if not v or not (v & 0x18):
                objs.append(_trust_obj(t, "msDS-SupportedEncryptionTypes", "absent (RC4)" if not v else f"0x{v:X}", "0x18 (AES128 + AES256)"))
        if unknown and not objs and len(unknown) == len(_external_trusts(ctx)):
            return CheckOutcome("not_evaluated", message="Types de chiffrement des approbations non collectés (collecteur antérieur).")
        return CheckOutcome("fail" if objs else "pass", objs, evidence={"not_evaluated": unknown})

    def remediation(self, obj, ctx):
        target = str(obj.details["target"])
        target_q = q(target, "domain")
        body = f"""
# Des deux côtés de l'approbation (administrateur de chaque domaine) :
ksetup /setenctypeattr {target} AES128-CTS-HMAC-SHA1-96 AES256-CTS-HMAC-SHA1-96
Get-ADTrust -Identity {target_q} -Properties msDS-SupportedEncryptionTypes | Select-Object Name, msDS-SupportedEncryptionTypes
# Équivalent graphique : Domaines et approbations AD > Propriétés de l'approbation > « L'autre domaine prend en charge le chiffrement AES Kerberos ».
"""
        return manual_step(self.id, f"Activer AES sur l'approbation {obj.name}", obj.name, body, risk="low",
                           prerequisites=["Coordonner la modification avec les administrateurs du domaine distant."],
                           explanation=[{"command": "ksetup /setenctypeattr", "explanation": "Déclare les types de chiffrement AES pris en charge pour l'approbation."}])


@register
class InactiveTrusts(Check):
    id = "ADS-INF-020"
    title = "Approbations probablement inactives"
    category = "infrastructure"
    severity = "low"
    description = f"Objets d'approbation non modifiés depuis plus de {TRUST_INACTIVE_DAYS} jours (le mot de passe d'approbation change tous les 30 jours)."
    technical_details = ("Le secret d'une approbation active est renouvelé tous les 30 jours, ce qui met à jour l'objet d'approbation (TDO). "
                         "Un TDO inchangé depuis longtemps indique un domaine distant disparu ou injoignable.")
    risk = "Approbation orpheline : si le nom du domaine distant est réutilisé ou usurpé, elle redevient exploitable."
    business_risk = "Hygiène des relations inter-domaines."
    detection = f"whenChanged du TDO antérieur à {TRUST_INACTIVE_DAYS} jours."
    recommendation = "Vérifier l'approbation (netdom trust /verify) et la supprimer si le domaine distant n'existe plus."
    references = [REF["sid_filtering"]]
    requires = ("trusts",)
    collection_commands = [TRUST_CMD]
    regression_risk = "Faible si le domaine distant est bien retiré."
    validation_procedure = "Approbation supprimée ou vérifiée avec succès (whenChanged récent)."

    def evaluate(self, ctx):
        objs = []
        for t in _external_trusts(ctx):
            age = ctx.days_since(t.when_changed)
            if age is not None and age > TRUST_INACTIVE_DAYS:
                objs.append(_trust_obj(t, "whenChanged", t.when_changed, f"< {TRUST_INACTIVE_DAYS} jours", age=fmt_days(age)))
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        target = str(obj.details["target"])
        q(target, "domain")
        q(ctx.domain_name, "domain")
        body = f"""
netdom trust {ctx.domain_name} /domain:{target} /verify
# Si le domaine distant n'existe plus : supprimer l'approbation (Domaines et approbations AD) ou
# netdom trust {ctx.domain_name} /domain:{target} /remove
"""
        return manual_step(self.id, f"Vérifier ou supprimer l'approbation {obj.name}", obj.name, body, risk="low", modules=(),
                           prerequisites=["Confirmer avec les responsables du domaine distant."],
                           explanation=[{"command": "netdom trust /verify", "explanation": "Teste le canal sécurisé de l'approbation."}])


@register
class DcRefusePasswordChange(Check):
    id = "ADS-INF-021"
    title = "Contrôleurs de domaine refusant les changements de mot de passe machine"
    category = "infrastructure"
    severity = "medium"
    description = "La valeur RefusePasswordChange = 1 est définie sur un DC : il refuse que les ordinateurs renouvellent leur mot de passe."
    technical_details = (r"HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\RefusePasswordChange (défaut 0), "
                         "équivalent de la stratégie « Contrôleur de domaine : refuser les modifications de mot de passe du compte ordinateur ».")
    risk = "Les mots de passe machine ne sont plus renouvelés : un secret volé reste valide indéfiniment."
    business_risk = "Persistance d'un attaquant sur les postes et serveurs."
    detection = "RefusePasswordChange = 1 sur un DC joignable."
    recommendation = "Remettre la valeur à 0 (ou la supprimer) via la GPO des contrôleurs de domaine."
    references = [{"title": "Domain controller: Refuse machine account password changes (Microsoft Learn)",
                   "url": "https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/domain-controller-refuse-machine-account-password-changes"}]
    requires = ("domain_controllers",)
    collection_commands = [HOST_CMD.replace("Get-SmbServerConfiguration", r"HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters; Get-SmbServerConfiguration")]
    regression_risk = "Faible."
    validation_procedure = "RefusePasswordChange absent ou égal à 0."

    def evaluate(self, ctx):
        evaluated, unknown = _hosts(ctx)
        objs = []
        for dc in evaluated:
            if not dc.host.registry_ok:
                unknown.append(dc.name)
                continue
            v = dc.host.registry.RefusePasswordChange
            if v == 1:
                objs.append(dc_obj(dc, "RefusePasswordChange", v, 0, raw_value=v))
        return _outcome(objs, [d for d in evaluated if d.name not in unknown], unknown)

    def remediation(self, obj, ctx):
        return dc_registry_step(self.id, dc_host=obj.details["hostname"], key=r"HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters",
                                value_name="RefusePasswordChange", value=0, title=f"Autoriser le renouvellement des mots de passe machine sur {obj.name}",
                                risk="low", prerequisites=[], current=obj.details.get("raw_value"),
                                gpo_setting="Contrôleur de domaine : refuser les modifications de mot de passe du compte ordinateur = Désactivé",
                                why="Positionne RefusePasswordChange = 0 : le DC accepte à nouveau les renouvellements de mot de passe machine.")


@register
class JavaSchema(Check):
    id = "ADS-INF-022"
    title = "Extension de schéma Java (RFC 2713) présente"
    category = "infrastructure"
    severity = "low"
    description = "Le schéma contient les attributs de stockage d'objets Java (javaClassName, javaSerializedData...)."
    technical_details = ("Ces attributs permettent de stocker des objets Java sérialisés dans l'annuaire. Une application Java qui lit l'annuaire "
                         "via JNDI et désérialise ces objets peut exécuter du code fourni par quiconque peut écrire un tel objet.")
    risk = "Exécution de code dans les applications Java interrogeant l'annuaire (attaques de type JNDI/désérialisation)."
    business_risk = "Compromission de serveurs applicatifs."
    detection = "Attribut javaClassName présent dans le schéma."
    recommendation = ("Rechercher les objets utilisant ces attributs ; s'ils sont inutiles, restreindre leur création. "
                      "Les extensions de schéma ne peuvent pas être supprimées, seulement désactivées (defunct) avec précaution.")
    references = [{"title": "RFC 2713 - Schema for Representing Java Objects in an LDAP Directory",
                   "url": "https://www.rfc-editor.org/rfc/rfc2713"}]
    requires = ("domain",)
    collection_commands = ["Get-ADObject -SearchBase <Schema> -LDAPFilter '(lDAPDisplayName=javaClassName)'"]
    regression_risk = "Élevé en cas de désactivation de classes de schéma : opération à réserver à des experts."
    validation_procedure = "Aucun objet utilisant javaClassName / javaSerializedData."

    def evaluate(self, ctx):
        d = ctx.domain
        if "java_schema" not in d.model_fields_set:
            return CheckOutcome("not_evaluated", message="Présence du schéma Java non collectée (collecteur antérieur).")
        if d.java_schema:
            return CheckOutcome("fail", [ObjectFinding(name=ctx.domain_name, object_type="schema", distinguished_name=d.distinguished_name,
                                                       attribute="javaClassName (schéma)", current_value="présent", recommended_value="absent ou inutilisé")])
        return CheckOutcome("pass")

    def remediation(self, obj, ctx):
        body = """
# Objets Java stockés dans l'annuaire (doivent être justifiés) :
Get-ADObject -LDAPFilter '(|(javaClassName=*)(javaSerializedData=*)(javaCodebase=*))' -Properties javaClassName, whenChanged
"""
        return manual_step(self.id, "Inventorier l'usage du schéma Java", ctx.domain_name, body, risk="low",
                           prerequisites=["Identifier les applications Java interrogeant l'annuaire."],
                           explanation=[{"command": "Get-ADObject -LDAPFilter '(javaClassName=*)'", "explanation": "Liste les objets Java stockés."}])


DNS_CMD = "Get-DnsServerZone -ComputerName <DC> (SecureSecondaries)"


@register
class DnsZoneTransferAny(Check):
    id = "ADS-INF-023"
    title = "Transferts de zone DNS autorisés vers n'importe quel serveur"
    category = "infrastructure"
    severity = "medium"
    description = "Une zone DNS autorise les transferts de zone (AXFR) vers tout serveur (SecureSecondaries = TransferAnyServer)."
    technical_details = "Un transfert de zone livre en une requête l'intégralité des enregistrements : noms et adresses de tous les serveurs et postes."
    risk = "Cartographie complète du réseau par un attaquant non authentifié."
    business_risk = "Reconnaissance facilitée."
    detection = "SecureSecondaries = TransferAnyServer."
    recommendation = "Interdire les transferts (zones intégrées à AD) ou les limiter aux serveurs de noms de la zone."
    references = [REF["dns_secure"]]
    requires = ("dns",)
    collection_commands = [DNS_CMD]
    regression_risk = "Faible : les zones intégrées à AD se répliquent par l'annuaire, pas par transfert."
    validation_procedure = "SecureSecondaries ≠ TransferAnyServer."

    def evaluate(self, ctx):
        zones = ctx.snapshot.dns_zones
        if zones and all(z.secure_secondaries is None for z in zones):
            return CheckOutcome("not_evaluated", message="Paramètre de transfert de zone non collecté.")
        objs, seen = [], set()
        for z in zones:
            key = (z.name.lower(), None if z.is_ds_integrated else z.server.lower())
            if z.secure_secondaries == "TransferAnyServer" and key not in seen:
                seen.add(key)
                objs.append(ObjectFinding(name=z.name, object_type="dnsZone", attribute="SecureSecondaries", current_value=z.secure_secondaries,
                                          recommended_value="NoTransfer (ou TransferToZoneNameServer)",
                                          details={"server": z.server, "ds_integrated": z.is_ds_integrated}))
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        zone, server = q(obj.name, "zone"), q(str(obj.details["server"]), "hostname")
        new = "NoTransfer" if obj.details.get("ds_integrated") else "TransferToZoneNameServer"
        read = "(Get-DnsServerZone -ComputerName $Target -Name $Zone).SecureSecondaries"
        def script(value):
            return f"""
$Zone = {zone}
$Target = {server}
$ADS.before = {read}
Set-DnsServerPrimaryZone -ComputerName $Target -Name $Zone -SecureSecondaries {value}
$ADS.after = {read}
$ADS.compliant = ([string]$ADS.after -eq '{value}')
"""
        verify = f"""
$Zone = {zone}
$Target = {server}
$ADS.after = {read}
$ADS.compliant = ([string]$ADS.after -ne 'TransferAnyServer')
"""
        title = f"Restreindre les transferts de la zone {obj.name}"
        return RemediationStep(
            title=title, risk="low", prerequisites=["Vérifier qu'aucun serveur secondaire externe n'a besoin de transferts de cette zone."],
            script=wrap("remediation", self.id, title, obj.name, script(new), modules=("DnsServer",), pin_server=False),
            rollback_script=wrap("rollback", self.id, "Rollback: " + title, obj.name, script("TransferAnyServer"), modules=("DnsServer",), pin_server=False),
            verification_script=wrap("verification", self.id, "Verify: " + title, obj.name, verify, modules=("DnsServer",), pin_server=False),
            explanation=[{"command": f"Set-DnsServerPrimaryZone -SecureSecondaries {new}", "explanation": "Interdit les transferts de zone vers des serveurs arbitraires."}],
            changes=[{"object": obj.name, "attribute": "SecureSecondaries", "before": "TransferAnyServer", "after": new}])


@register
class DnsZoneCreateChild(Check):
    id = "ADS-INF-024"
    title = "Tout utilisateur peut créer des enregistrements DNS (zones intégrées à AD)"
    category = "infrastructure"
    severity = "medium"
    description = "La DACL d'une zone DNS intégrée à AD accorde la création d'objets enfants (enregistrements) à Authenticated Users ou à un groupe large."
    technical_details = ("C'est le réglage par défaut des zones intégrées à AD : il permet aux machines d'enregistrer leur nom (mise à jour dynamique sécurisée). "
                         "Il permet aussi à n'importe quel compte de créer des noms encore inexistants (ex. « wpad », enregistrement générique « * ») "
                         "pointant vers sa machine, et donc d'intercepter des connexions et des authentifications (ADIDNS spoofing).")
    risk = "Usurpation de noms DNS internes (WPAD, noms mal saisis) et capture d'authentifications NTLM."
    business_risk = "Vol d'identifiants depuis n'importe quel compte du domaine."
    detection = "ACE Allow CreateChild (ou GenericAll/GenericWrite) pour Authenticated Users, Everyone, Domain Users ou Anonymous sur un objet dnsZone."
    recommendation = ("Créer des enregistrements statiques pour les noms sensibles (« wpad », « * » selon les besoins, ou bloquer WPAD), "
                      "et, si les inscriptions dynamiques sont faites par le serveur DHCP, restreindre la création au compte DHCP et aux ordinateurs.")
    references = [{"title": "DNS dynamic updates and security (Microsoft Learn)",
                   "url": "https://learn.microsoft.com/troubleshoot/windows-server/networking/configure-dns-dynamic-updates-windows-server-2003"}]
    requires = ("dns_acls",)
    collection_commands = ["Get-ADObject -SearchBase DC=DomainDnsZones,... -LDAPFilter '(objectClass=dnsZone)' + DACL"]
    regression_risk = "Élevé si la création est retirée sans alternative : les nouveaux postes ne pourront plus s'enregistrer dans le DNS."
    validation_procedure = "Enregistrements sensibles créés et/ou droit de création restreint."

    def evaluate(self, ctx):
        objs = []
        for acl in ctx.snapshot.dns_zone_acls:
            for ace in acl.aces:
                label = ctx.broad_principal_name(ace.trustee_sid)
                rights = {r.strip() for r in ace.rights.split(",")}
                # Domain Computers is the recommended restriction (machines register their own records): not flagged
                if (ace.type == "Allow" and label and label not in ("Pre-Windows 2000 Compatible Access", "Domain Computers")
                        and rights & {"CreateChild", "GenericAll", "GenericWrite"} and (ace.inheritance_type or "None") not in ("Descendents", "Children")):
                    objs.append(ObjectFinding(name=acl.object_name or acl.object_dn.split(",")[0][3:], object_type="dnsZone",
                                              distinguished_name=acl.object_dn, sid=ace.trustee_sid, attribute=f"ACE {label}",
                                              current_value=ace.rights, recommended_value="création réservée aux ordinateurs / au compte DHCP"))
                    break
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        zone = q(obj.name, "zone")
        body = f"""
# Zone {comment_safe(obj.name)} : vérifier les enregistrements sensibles existants
Get-DnsServerResourceRecord -ZoneName {zone} -Name 'wpad' -ErrorAction SilentlyContinue
Get-DnsServerResourceRecord -ZoneName {zone} -Name '*' -ErrorAction SilentlyContinue
# Option 1 (sans impact) : créer un enregistrement statique « wpad » géré par les administrateurs, ou bloquer WPAD
#   (liste de blocage des requêtes globales du serveur DNS, activée par défaut pour wpad et isatap).
# Option 2 (impact sur l'inscription dynamique) : retirer CreateChild à Authenticated Users sur la zone et confier les
#   inscriptions au serveur DHCP (compte dédié) ; à tester sur une zone pilote.
"""
        return manual_step(self.id, f"Limiter la création d'enregistrements dans la zone {obj.name}", obj.distinguished_name or obj.name, body,
                           risk="medium", modules=("DnsServer",),
                           prerequisites=["Choisir l'option en fonction du mode d'inscription DNS des postes (client ou DHCP)."],
                           explanation=[{"command": "Get-DnsServerResourceRecord -Name wpad / *", "explanation": "Vérifie si les noms sensibles sont déjà protégés."}])


@register
class StaleClusterPasswords(Check):
    id = "ADS-INF-025"
    title = "Comptes de cluster dont le mot de passe n'est plus renouvelé"
    category = "infrastructure"
    severity = "low"
    description = ("Objets ordinateurs de cluster (nom de cluster, points d'accès clients) dont le mot de passe n'a pas changé depuis "
                   "« computer_password_max_age_days » jours.")
    technical_details = ("Les objets de cluster (SPN MSClusterVirtualServer/...) sont gérés par le service de cluster, qui renouvelle leur mot de passe. "
                         "Un mot de passe figé révèle un cluster détruit sans nettoyage ou un objet orphelin, dont le secret reste valide. "
                         "Ces objets sont exclus des contrôles d'inactivité (ADS-INF-012/013) car leur dernière connexion n'est pas significative.")
    risk = "Objets machine orphelins au secret figé, réutilisables par un attaquant."
    business_risk = "Hygiène de l'annuaire."
    detection = "Ordinateur activé avec un SPN MSClusterVirtualServer/... et pwdLastSet antérieur au seuil."
    recommendation = "Vérifier avec l'équipe système si le cluster existe toujours ; sinon, supprimer l'objet (Remove-Cluster -CleanupAD lors du démantèlement)."
    references = [{"title": "Troubleshoot issues with accounts used by failover clusters (Microsoft Learn)",
                   "url": "https://learn.microsoft.com/troubleshoot/windows-server/high-availability/troubleshoot-issues-accounts-used-failover-clusters"}]
    requires = ("computers",)
    collection_commands = [COMPUTER_CMD + ",servicePrincipalName"]
    regression_risk = "Élevé en cas de suppression d'un objet encore utilisé par un cluster : vérifier avant toute action."
    validation_procedure = "Objet supprimé ou mot de passe renouvelé."

    def evaluate(self, ctx):
        limit = ctx.settings["computer_password_max_age_days"]
        objs = []
        for c in ctx.snapshot.computers:
            if c.enabled and is_cluster_object(c):
                age = ctx.days_since(c.pwd_last_set)
                if age is not None and age > limit:
                    objs.append(computer_obj(c, "pwdLastSet", c.pwd_last_set, f"< {limit} jours", password_age=fmt_days(age)))
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        dn = q(obj.distinguished_name or "", "dn")
        body = f"""
Get-ADComputer -Identity {dn} -Properties servicePrincipalName, pwdLastSet, description | Select-Object Name, pwdLastSet, servicePrincipalName
# Si le cluster existe : vérifier l'état de la ressource Nom réseau (Failover Cluster Manager > Réparer l'objet Active Directory).
# Si le cluster a été détruit : supprimer l'objet après accord de l'équipe système.
"""
        return manual_step(self.id, f"Vérifier l'objet de cluster {obj.name}", obj.distinguished_name or obj.name, body, risk="medium",
                           prerequisites=["Validation de l'équipe en charge des clusters."],
                           explanation=[{"command": "Get-ADComputer -Properties servicePrincipalName", "explanation": "Identifie le cluster et le nom réseau associés."}])


SSO_ACCOUNT_NAMES = {"azureadssoacc", "azureadsso"}
SSO_MAX_AGE_DAYS = 30


@register
class SeamlessSsoKeyAge(Check):
    id = "ADS-INF-026"
    title = "Clé Kerberos du compte d'authentification unique Microsoft Entra non renouvelée"
    category = "infrastructure"
    severity = "medium"
    description = f"Le mot de passe du compte ordinateur AZUREADSSOACC (Seamless SSO) a plus de {SSO_MAX_AGE_DAYS} jours."
    technical_details = ("Ce compte représente Microsoft Entra ID dans la forêt : quiconque obtient son hash peut forger des tickets Kerberos acceptés "
                         "par Entra ID pour n'importe quel utilisateur synchronisé. Microsoft recommande de renouveler sa clé au moins tous les 30 jours "
                         "avec Update-AzureADSSOForest.")
    risk = "Usurpation de n'importe quel utilisateur synchronisé auprès des services cloud (silver ticket Entra)."
    business_risk = "Compromission des accès Microsoft 365 / Entra."
    detection = f"Ordinateur AZUREADSSOACC avec pwdLastSet antérieur à {SSO_MAX_AGE_DAYS} jours."
    recommendation = "Renouveler la clé avec Update-AzureADSSOForest (une seule fois par forêt) et planifier ce renouvellement."
    references = [{"title": "Microsoft Entra Seamless SSO - FAQ (roll over the Kerberos decryption key)",
                   "url": "https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-sso-faq"}]
    requires = ("computers",)
    collection_commands = ["Get-ADComputer AZUREADSSOACC -Properties pwdLastSet"]
    regression_risk = "Faible si la procédure Microsoft est suivie (ne pas l'exécuter plusieurs fois de suite)."
    validation_procedure = f"pwdLastSet de AZUREADSSOACC inférieur à {SSO_MAX_AGE_DAYS} jours."

    def evaluate(self, ctx):
        objs = []
        for c in ctx.snapshot.computers:
            if c.name.lower() in SSO_ACCOUNT_NAMES or (c.sam or "").rstrip("$").lower() in SSO_ACCOUNT_NAMES:
                age = ctx.days_since(c.pwd_last_set)
                if age is None or age > SSO_MAX_AGE_DAYS:
                    objs.append(computer_obj(c, "pwdLastSet", c.pwd_last_set or "jamais", f"< {SSO_MAX_AGE_DAYS} jours", key_age=fmt_days(age)))
        return CheckOutcome("fail" if objs else "pass", objs)

    def remediation(self, obj, ctx):
        body = """
# Sur le serveur Microsoft Entra Connect, avec un compte administrateur du domaine :
#   Import-Module 'C:\\Program Files\\Microsoft Azure Active Directory Connect\\AzureADSSO.psd1'
#   New-AzureADSSOAuthenticationContext
#   $creds = Get-Credential
#   Update-AzureADSSOForest -OnPremCredentials $creds
# Ne PAS exécuter Update-AzureADSSOForest plusieurs fois de suite pour la même forêt.
Get-ADComputer -Identity 'AZUREADSSOACC' -Properties pwdLastSet | Select-Object Name, pwdLastSet
"""
        return manual_step(self.id, "Renouveler la clé Kerberos de Seamless SSO", obj.distinguished_name or obj.name, body, risk="low",
                           prerequisites=["Accès au serveur Microsoft Entra Connect et à un compte administrateur Entra (rôle Hybrid Identity Administrator)."],
                           explanation=[{"command": "Update-AzureADSSOForest (procédure)", "explanation": "Génère une nouvelle clé côté AD et la transmet à Entra ID."}])


@register
class StaleBackups(Check):
    id = "ADS-INF-027"
    title = "Sauvegarde de l'annuaire absente ou trop ancienne"
    category = "infrastructure"
    severity = "high"
    description = "La dernière sauvegarde d'une partition de l'annuaire (domaine, configuration, schéma) date de plus de « backup_max_age_days » jours."
    technical_details = ("Une sauvegarde état système ou AD met à jour l'attribut dSASignature de chaque partition (lu par repadmin /showbackup). "
                         "Sans sauvegarde récente, la restauration après un rançongiciel ou une corruption est impossible ou provoquerait une perte de données.")
    risk = "Impossibilité de restaurer l'annuaire après un incident majeur."
    business_risk = "Arrêt prolongé de l'activité, reconstruction complète de la forêt."
    detection = "Date d'origine de dSASignature antérieure au seuil, ou jamais renseignée, sur une partition dont les métadonnées ont été lues."
    recommendation = "Mettre en place une sauvegarde état système quotidienne d'au moins deux DC par domaine, hors ligne ou immuable, et tester la restauration."
    references = [{"title": "Determine the backup status of AD DS (repadmin /showbackup) - Microsoft Learn",
                   "url": "https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/dd941837(v=ws.10)"}]
    requires = ("domain",)
    collection_commands = ["Get-ADReplicationAttributeMetadata -Object <partition> -Properties dSASignature"]
    regression_risk = "Aucun."
    validation_procedure = "repadmin /showbackup : date récente sur chaque partition."

    def evaluate(self, ctx):
        d = ctx.domain
        read = [b for b in d.backups if b.read]
        if not read:
            return CheckOutcome("not_evaluated", message="Métadonnées de sauvegarde (dSASignature) non lues.")
        limit = ctx.settings["backup_max_age_days"]
        objs = []
        for b in read:
            age = ctx.days_since(b.last_backup)
            if age is None or age > limit:
                objs.append(ObjectFinding(name=b.partition.split(",")[0][3:] if b.partition.upper().startswith("CN=") else ctx.domain_name,
                                          object_type="namingContext", distinguished_name=b.partition, attribute="dSASignature (dernière sauvegarde)",
                                          current_value=b.last_backup or "jamais", recommended_value=f"< {limit} jours", details={"age": fmt_days(age)}))
        return CheckOutcome("fail" if objs else "pass", objs, evidence={"threshold_days": limit})

    def remediation(self, obj, ctx):
        body = """
# État des sauvegardes vu par l'annuaire :
repadmin /showbackup *
# Sauvegarde état système d'un DC (Windows Server Backup) vers un volume dédié :
#   wbadmin start systemstatebackup -backuptarget:<volume> -quiet
# Conserver des copies hors ligne / immuables et tester une restauration en environnement isolé.
"""
        return manual_step(self.id, "Mettre en place une sauvegarde régulière de l'annuaire", obj.distinguished_name or obj.name, body, risk="low",
                           modules=(), prerequisites=["Solution de sauvegarde prenant en charge l'état système des DC."],
                           explanation=[{"command": "repadmin /showbackup", "explanation": "Affiche la date de dernière sauvegarde de chaque partition."}])
