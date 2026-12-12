"""F. Infrastructure."""
from __future__ import annotations

import re
from datetime import datetime, timezone

from ...powershell.literals import is_valid, q
from ...powershell.templates import wrap
from ..base import Check, CheckOutcome, ObjectFinding, RemediationStep
from ..registry import register
from . import computer_obj, fmt_days
from ._common import REF, manual_step
from .ldap_auth import HOST_CMD, dc_obj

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
