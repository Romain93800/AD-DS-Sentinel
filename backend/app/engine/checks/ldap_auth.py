"""C. LDAP et authentification (paramètres effectifs des contrôleurs de domaine)."""
from __future__ import annotations

from ...collector.snapshot import DomainController
from ...powershell.literals import q
from ...powershell.templates import wrap
from ..base import AnalysisContext, Check, CheckOutcome, ObjectFinding, RemediationStep
from ..registry import register
from ._common import REF, dc_registry_step

NTDS = r"HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters"
LSA = r"HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
HOST_CMD = ("Invoke-Command -ComputerName <DC> { Get-ItemProperty " + NTDS + ", " + LSA +
            "; Get-SmbServerConfiguration; Get-Service Spooler; Get-HotFix }")


def dc_obj(dc: DomainController, attribute: str, current, recommended, **details) -> ObjectFinding:
    return ObjectFinding(name=dc.name, object_type="domainController", distinguished_name=dc.computer_dn,
                         attribute=attribute, current_value=current, recommended_value=recommended,
                         details={"hostname": dc.hostname, "os": dc.os, "site": dc.site, **details})


def _hosts(ctx: AnalysisContext):
    """Split DCs into (evaluable, unevaluable names)."""
    ok, unknown = [], []
    for dc in ctx.snapshot.domain_controllers:
        if dc.host and dc.host.reachable:
            ok.append(dc)
        else:
            unknown.append(dc.name)
    return ok, unknown


def _outcome(objs, evaluated, unknown, **ev):
    if not evaluated:
        return CheckOutcome("not_evaluated", message="Aucun contrôleur de domaine n'a pu être interrogé à distance (WinRM).",
                            evidence={"unreachable_dcs": unknown})
    msg = f"{len(unknown)} contrôleur(s) non évalué(s) : {', '.join(unknown)}" if unknown else None
    return CheckOutcome("fail" if objs else "pass", objs, message=msg,
                        evidence={"evaluated_dcs": [d.name for d in evaluated], "unreachable_dcs": unknown, **ev})


def _is_2025(dc: DomainController) -> bool:
    return bool(dc.os_version and "26100" in dc.os_version) or "2025" in (dc.os or "")


@register
class LdapSigning(Check):
    id = "ADS-LDP-001"
    title = "Signature LDAP non exigée"
    category = "ldap_auth"
    severity = "high"
    description = "Les contrôleurs de domaine acceptent des liaisons LDAP simples ou SASL non signées."
    technical_details = ("Valeur effective de " + NTDS + r"\LDAPServerIntegrity : 0 = aucune, 1 = négociée (défaut), 2 = exigée. "
                         "Sans signature, une session LDAP peut être relayée (NTLM relay) ou altérée en transit.")
    risk = "Relais NTLM vers LDAP permettant de modifier l'annuaire (ajout de membres, RBCD, shadow credentials)."
    business_risk = "Compromission du domaine depuis le réseau interne sans identifiant privilégié."
    detection = "LDAPServerIntegrity ≠ 2 (valeur absente = 1, défaut) sur au moins un DC joignable."
    recommendation = ("Auditer d'abord les liaisons non signées (événement 2887 quotidien, puis 2889 détaillé avec "
                      "« 16 LDAP Interface Events » = 2), corriger les clients, puis exiger la signature via la GPO des contrôleurs de domaine.")
    references = [REF["ldap_signing"]]
    requires = ("domain_controllers",)
    collection_commands = [HOST_CMD, "Get-WinEvent -FilterHashtable @{LogName='Directory Service'; Id=2887} -MaxEvents 1"]
    regression_risk = "Élevé si des applications (appliances, scanners, anciens Linux) font des liaisons simples non signées sans TLS."
    validation_procedure = "LDAPServerIntegrity = 2 et absence de nouvel événement 2889 ; tester une liaison non signée (doit être refusée)."

    def evaluate(self, ctx):
        evaluated, unknown = _hosts(ctx)
        objs = []
        for dc in evaluated:
            if not dc.host.registry_ok:
                unknown.append(dc.name)
                continue
            v = dc.host.registry.LDAPServerIntegrity
            if v != 2:
                objs.append(dc_obj(dc, "LDAPServerIntegrity", "absent (défaut : 1 – négociée)" if v is None else v, 2,
                                   raw_value=v, unsigned_binds_24h=dc.host.ldap_unsigned_binds_24h))
        return _outcome(objs, [d for d in evaluated if d.name not in unknown], unknown)

    def remediation(self, obj, ctx):
        binds = obj.details.get("unsigned_binds_24h")
        prereq = []
        if binds is None:
            prereq.append("Volume de liaisons non signées inconnu (événement 2887 non collecté) : l'auditer avant d'imposer la signature.")
        elif binds > 0:
            prereq.append(f"{binds} liaison(s) non signée(s) détectée(s) sur 24 h (événement 2887) : identifier les clients via l'événement 2889 et les corriger AVANT d'imposer la signature.")
        else:
            prereq.append("Aucune liaison non signée signalée sur 24 h (événement 2887) : risque de régression réduit.")
        return dc_registry_step(self.id, dc_host=obj.details["hostname"], key=NTDS, value_name="LDAPServerIntegrity", value=2,
                                title=f"Exiger la signature LDAP sur {obj.name}", risk="high" if binds else "medium",
                                prerequisites=prereq, current=obj.details.get("raw_value"),
                                gpo_setting="Contrôleur de domaine : conditions requises pour la signature de serveur LDAP = Exiger la signature",
                                why="Positionne LDAPServerIntegrity = 2 : le DC rejette toute liaison non signée hors LDAPS.")


@register
class LdapChannelBinding(Check):
    id = "ADS-LDP-002"
    title = "Liaison de canal LDAP (channel binding) non appliquée"
    category = "ldap_auth"
    severity = "medium"
    description = "Les contrôleurs de domaine n'imposent pas la liaison de canal (EPA) sur LDAPS."
    technical_details = (NTDS + r"\LdapEnforceChannelBinding : 0 = jamais, 1 = si pris en charge, 2 = toujours. Sans liaison de canal, "
                         "une authentification NTLM peut être relayée vers LDAPS. Windows Server 2025 applique 1 par défaut.")
    risk = "Relais NTLM vers LDAPS (contourne la signature LDAP)."
    business_risk = "Modification de l'annuaire par un attaquant interne non privilégié."
    detection = "LdapEnforceChannelBinding absent ou 0 (hors Windows Server 2025 où l'absence vaut 1)."
    recommendation = "Passer à 1 (« si pris en charge »), surveiller l'événement 3039, puis passer à 2."
    references = [REF["cbt"]]
    requires = ("domain_controllers",)
    collection_commands = [HOST_CMD]
    regression_risk = "Faible à 1 ; moyen à 2 pour les clients LDAPS anciens ne supportant pas CBT."
    validation_procedure = "LdapEnforceChannelBinding ≥ 1."

    def evaluate(self, ctx):
        evaluated, unknown = _hosts(ctx)
        objs = []
        for dc in evaluated:
            if not dc.host.registry_ok:
                unknown.append(dc.name)
                continue
            v = dc.host.registry.LdapEnforceChannelBinding
            effective = (1 if _is_2025(dc) else 0) if v is None else v
            if effective < 1:
                objs.append(dc_obj(dc, "LdapEnforceChannelBinding", "absent (défaut : 0)" if v is None else v, "1 puis 2", raw_value=v))
        return _outcome(objs, [d for d in evaluated if d.name not in unknown], unknown)

    def remediation(self, obj, ctx):
        return dc_registry_step(self.id, dc_host=obj.details["hostname"], key=NTDS, value_name="LdapEnforceChannelBinding", value=1,
                                title=f"Activer la liaison de canal LDAP sur {obj.name}", risk="low",
                                prerequisites=["Contrôleur à jour (mises à jour de mars 2020 ou ultérieures)."],
                                current=obj.details.get("raw_value"),
                                gpo_setting="Contrôleur de domaine : exigences de jeton de liaison de canal du serveur LDAP = Si pris en charge",
                                why="LdapEnforceChannelBinding = 1 : les clients supportant CBT sont vérifiés ; passage à 2 après audit de l'événement 3039.")


@register
class AnonymousLdap(Check):
    id = "ADS-LDP-003"
    title = "Accès LDAP anonyme autorisé (dSHeuristics)"
    category = "ldap_auth"
    severity = "high"
    description = "Le 7e caractère de dSHeuristics vaut 2 : les opérations LDAP anonymes sont autorisées sur la forêt."
    technical_details = "CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,<forêt> — attribut dSHeuristics, caractère fLDAPBlockAnonOps."
    risk = "Énumération anonyme de l'annuaire (utilisateurs, groupes, configuration), préalable à des attaques ciblées."
    business_risk = "Exposition de l'organisation à la reconnaissance sans authentification."
    detection = "len(dSHeuristics) ≥ 7 ET dSHeuristics[6] = '2'."
    recommendation = "Remettre le 7e caractère à 0 (ou effacer l'attribut s'il ne contient que des zéros)."
    references = [REF["anonymous_ldap"]]
    requires = ("domain",)
    collection_commands = ["Get-ADObject 'CN=Directory Service,CN=Windows NT,CN=Services,<ConfigurationNC>' -Properties dSHeuristics"]
    regression_risk = "Faible, sauf application historique interrogeant l'annuaire anonymement."
    validation_procedure = "Le 7e caractère de dSHeuristics doit être différent de 2."

    def evaluate(self, ctx):
        d = ctx.domain
        h = d.ds_heuristics or ""
        if len(h) >= 7 and h[6] == "2":
            fixed = h[:6] + "0" + h[7:]
            dn = f"CN=Directory Service,CN=Windows NT,CN=Services,{d.configuration_dn}" if d.configuration_dn else None
            obj = ObjectFinding(name="Directory Service", object_type="configuration", distinguished_name=dn,
                                attribute="dSHeuristics", current_value=h, recommended_value=fixed)
            return CheckOutcome("fail", [obj])
        return CheckOutcome("pass", evidence={"dSHeuristics": h or None})

    def remediation(self, obj, ctx):
        if not obj.distinguished_name:
            return None
        dn = q(obj.distinguished_name, "dn")
        old = q(str(obj.current_value), "dsheuristics")
        new = str(obj.recommended_value)
        new_q = q(new, "dsheuristics")
        cap = "(Get-ADObject -Server $Server -Identity $Identity -Properties dSHeuristics).dSHeuristics"
        change = ("Set-ADObject -Server $Server -Identity $Identity -Clear dSHeuristics" if set(new) <= {"0"}
                  else f"Set-ADObject -Server $Server -Identity $Identity -Replace @{{ dSHeuristics = {new_q} }}")
        body = f"""
$Identity = {dn}
$ADS.before = {cap}
if ($ADS.before -ne {old}) {{ throw 'dSHeuristics a changé depuis la collecte : relancer un audit avant correction.' }}
{change}
$ADS.after = {cap}
$ADS.compliant = (-not $ADS.after) -or ($ADS.after.Length -lt 7) -or ($ADS.after[6] -ne '2')
"""
        rollback = f"""
$Identity = {dn}
Set-ADObject -Server $Server -Identity $Identity -Replace @{{ dSHeuristics = {old} }}
$ADS.after = {cap}
$ADS.compliant = $true
"""
        verify = f"""
$Identity = {dn}
$ADS.after = {cap}
$ADS.compliant = (-not $ADS.after) -or ($ADS.after.Length -lt 7) -or ($ADS.after[6] -ne '2')
"""
        title = "Bloquer les opérations LDAP anonymes (dSHeuristics)"
        return RemediationStep(
            title=title, risk="medium",
            script=wrap("remediation", self.id, title, obj.distinguished_name, body),
            rollback_script=wrap("rollback", self.id, "Rollback: " + title, obj.distinguished_name, rollback),
            verification_script=wrap("verification", self.id, "Verify: " + title, obj.distinguished_name, verify),
            prerequisites=["Membre d'Enterprise Admins (objet de la partition de configuration).",
                           "Identifier les applications utilisant des requêtes anonymes (journaux d'accès LDAP)."],
            explanation=[{"command": "Contrôle de la valeur courante", "explanation": "Le script s'arrête si la valeur a changé depuis l'audit (pas d'écrasement aveugle)."},
                         {"command": "Set-ADObject dSHeuristics", "explanation": "Seul le 7e caractère est modifié ; les autres réglages sont conservés."}],
            changes=[{"object": obj.distinguished_name, "attribute": "dSHeuristics", "before": obj.current_value, "after": new or "(effacé)"}])


@register
class LmCompatibility(Check):
    id = "ADS-AUTH-001"
    title = "NTLMv1 / LM acceptés par les contrôleurs de domaine"
    category = "ldap_auth"
    severity = "high"
    description = "LmCompatibilityLevel des DC est inférieur à 5 : ils acceptent les réponses LM et NTLMv1."
    technical_details = LSA + r"\LmCompatibilityLevel. Absent = 3 (Windows moderne) : le DC accepte encore NTLMv1. Seul 5 refuse LM et NTLMv1."
    risk = "Les réponses NTLMv1 se cassent en quelques heures (DES) et révèlent le hash NT, réutilisable (pass-the-hash)."
    business_risk = "Compromission de comptes, y compris de comptes machines de serveurs."
    detection = "LmCompatibilityLevel effectif < 5 sur un DC."
    recommendation = "Auditer l'usage de NTLMv1 (événement 4624, champ « Package Name (NTLM only) »), puis appliquer le niveau 5 par GPO."
    references = [REF["ntlm"]]
    requires = ("domain_controllers",)
    collection_commands = [HOST_CMD]
    regression_risk = "Élevé si des équipements anciens utilisent encore NTLMv1."
    validation_procedure = "LmCompatibilityLevel = 5 sur tous les DC."

    def evaluate(self, ctx):
        evaluated, unknown = _hosts(ctx)
        objs = []
        for dc in evaluated:
            if not dc.host.registry_ok:
                unknown.append(dc.name)
                continue
            v = dc.host.registry.LmCompatibilityLevel
            effective = 3 if v is None else v
            if effective < 5:
                objs.append(dc_obj(dc, "LmCompatibilityLevel", "absent (défaut : 3)" if v is None else v, 5, raw_value=v))
        return _outcome(objs, [d for d in evaluated if d.name not in unknown], unknown)

    def remediation(self, obj, ctx):
        return dc_registry_step(self.id, dc_host=obj.details["hostname"], key=LSA, value_name="LmCompatibilityLevel", value=5,
                                title=f"Refuser LM et NTLMv1 sur {obj.name}", risk="high",
                                prerequisites=["Auditer les authentifications NTLMv1 (4624) sur tous les DC pendant plusieurs semaines."],
                                current=obj.details.get("raw_value"),
                                gpo_setting="Sécurité réseau : niveau d'authentification LAN Manager = Envoyer uniquement NTLMv2, refuser LM et NTLM",
                                why="LmCompatibilityLevel = 5 : le DC refuse les réponses LM et NTLMv1.")


def _smb_step(check_id, dc_host, title, param, value: bool, current, why, prereq, risk) -> RemediationStep:
    host = q(dc_host, "hostname")
    read = (f"Invoke-Command -ComputerName $Target -ScriptBlock {{ (Get-SmbServerConfiguration).{param} }}")
    v = "$true" if value else "$false"
    body = f"""
$Target = {host}
$ADS.before = {read}
Invoke-Command -ComputerName $Target -ScriptBlock {{ Set-SmbServerConfiguration -{param} {v} -Force }}
$ADS.after = {read}
$ADS.compliant = ($ADS.after -eq {v})
"""
    rb = "$true" if current else "$false"
    rollback = f"""
$Target = {host}
Invoke-Command -ComputerName $Target -ScriptBlock {{ Set-SmbServerConfiguration -{param} {rb} -Force }}
$ADS.after = {read}
$ADS.compliant = $true
"""
    verify = f"""
$Target = {host}
$ADS.after = {read}
$ADS.compliant = ($ADS.after -eq {v})
"""
    return RemediationStep(
        title=title, risk=risk, prerequisites=prereq + ["WinRM accessible sur le contrôleur de domaine."],
        script=wrap("remediation", check_id, title, dc_host, body, modules=(), pin_server=False),
        rollback_script=wrap("rollback", check_id, "Rollback: " + title, dc_host, rollback, modules=(), pin_server=False),
        verification_script=wrap("verification", check_id, "Verify: " + title, dc_host, verify, modules=(), pin_server=False),
        explanation=[{"command": f"Set-SmbServerConfiguration -{param} {v} -Force", "explanation": why}],
        changes=[{"object": dc_host, "attribute": param, "before": current, "after": value}])


@register
class Smb1Enabled(Check):
    id = "ADS-AUTH-002"
    title = "SMBv1 activé sur des contrôleurs de domaine"
    category = "ldap_auth"
    severity = "high"
    description = "Le serveur SMB des DC accepte encore le protocole SMBv1."
    technical_details = "Get-SmbServerConfiguration.EnableSMB1Protocol. SMBv1 ne prend pas en charge le chiffrement ni la protection contre la rétrogradation (EternalBlue, WannaCry)."
    risk = "Exploitation de vulnérabilités critiques de SMBv1 et attaques par rétrogradation."
    business_risk = "Propagation de rançongiciels jusqu'aux contrôleurs de domaine."
    detection = "EnableSMB1Protocol = vrai sur un DC joignable."
    recommendation = "Désactiver SMBv1 (auditer d'abord avec Set-SmbServerConfiguration -AuditSmb1Access $true, événement 3000)."
    references = [REF["smb1"]]
    requires = ("domain_controllers",)
    collection_commands = [HOST_CMD]
    regression_risk = "Moyen : très anciens clients (XP/2003, NAS, copieurs) incapables de se connecter à SYSVOL/NETLOGON."
    validation_procedure = "EnableSMB1Protocol = faux."

    def evaluate(self, ctx):
        evaluated, unknown = _hosts(ctx)
        objs, ev = [], []
        for dc in evaluated:
            v = dc.host.smb.enable_smb1
            if v is None:
                unknown.append(dc.name)
                continue
            ev.append(dc)
            if v:
                objs.append(dc_obj(dc, "EnableSMB1Protocol", True, False))
        return _outcome(objs, ev, unknown)

    def remediation(self, obj, ctx):
        return _smb_step(self.id, obj.details["hostname"], f"Désactiver SMBv1 sur {obj.name}", "EnableSMB1Protocol", False, True,
                         "Désactive le protocole SMBv1 côté serveur.",
                         ["Auditer les accès SMBv1 (AuditSmb1Access, événement 3000 du journal SMBServer/Audit)."], "medium")


@register
class SmbSigning(Check):
    id = "ADS-AUTH-003"
    title = "Signature SMB non exigée sur des contrôleurs de domaine"
    category = "ldap_auth"
    severity = "high"
    description = "Le serveur SMB des DC n'exige pas la signature des paquets."
    technical_details = "Get-SmbServerConfiguration.RequireSecuritySignature. Exigée par défaut via la « Default Domain Controllers Policy » : un écart indique une modification."
    risk = "Relais NTLM vers SMB sur les DC et altération du trafic SYSVOL (GPO)."
    business_risk = "Compromission des contrôleurs de domaine depuis le réseau."
    detection = "RequireSecuritySignature = faux sur un DC joignable."
    recommendation = "Exiger la signature via GPO « Serveur réseau Microsoft : communications signées numériquement (toujours) »."
    references = [REF["smb_signing"]]
    requires = ("domain_controllers",)
    collection_commands = [HOST_CMD]
    regression_risk = "Faible : tous les clients Windows supportés signent SMB."
    validation_procedure = "RequireSecuritySignature = vrai."

    def evaluate(self, ctx):
        evaluated, unknown = _hosts(ctx)
        objs, ev = [], []
        for dc in evaluated:
            v = dc.host.smb.require_signing
            if v is None:
                unknown.append(dc.name)
                continue
            ev.append(dc)
            if not v:
                objs.append(dc_obj(dc, "RequireSecuritySignature", False, True))
        return _outcome(objs, ev, unknown)

    def remediation(self, obj, ctx):
        return _smb_step(self.id, obj.details["hostname"], f"Exiger la signature SMB sur {obj.name}", "RequireSecuritySignature",
                         True, False, "Le serveur SMB refusera les sessions non signées.",
                         ["Préférer la GPO des contrôleurs de domaine (méthode durable)."], "low")


@register
class SpoolerOnDC(Check):
    id = "ADS-AUTH-004"
    title = "Service Spouleur d'impression actif sur des contrôleurs de domaine"
    category = "ldap_auth"
    severity = "high"
    description = "Le service Spooler est démarré ou non désactivé sur un DC."
    technical_details = ("Le spouleur expose MS-RPRN, utilisable pour forcer le DC à s'authentifier vers une machine contrôlée (PrinterBug), "
                         "et a été la cible de vulnérabilités critiques (PrintNightmare).")
    risk = "Coercition d'authentification du DC (relais NTLM, délégation non contrainte) et exécution de code."
    business_risk = "Compromission du domaine."
    detection = "Service Spooler à l'état Running ou type de démarrage différent de Disabled."
    recommendation = "Arrêter et désactiver le spouleur sur tous les DC (sauf besoin documenté)."
    references = [REF["spooler"]]
    requires = ("domain_controllers",)
    collection_commands = [HOST_CMD]
    regression_risk = "Faible : un DC ne devrait pas être serveur d'impression. L'élagage des imprimantes publiées utilise le spouleur des DC."
    validation_procedure = "Service arrêté et StartType = Disabled."

    def evaluate(self, ctx):
        evaluated, unknown = _hosts(ctx)
        objs, ev = [], []
        for dc in evaluated:
            s = dc.host.spooler
            if s is None:
                unknown.append(dc.name)
                continue
            ev.append(dc)
            if (s.status or "").lower() == "running" or (s.start_type or "").lower() != "disabled":
                objs.append(dc_obj(dc, "Spooler", f"{s.status} / {s.start_type}", "Stopped / Disabled", start_type=s.start_type))
        return _outcome(objs, ev, unknown)

    def remediation(self, obj, ctx):
        host = q(obj.details["hostname"], "hostname")
        start = obj.details.get("start_type") or "Automatic"
        start_q = q(start if start in ("Automatic", "Manual", "Disabled", "AutomaticDelayedStart") else "Automatic", "service")
        read = "Invoke-Command -ComputerName $Target -ScriptBlock { $s = Get-Service -Name Spooler; '{0}/{1}' -f $s.Status, $s.StartType }"
        body = f"""
$Target = {host}
$ADS.before = {read}
Invoke-Command -ComputerName $Target -ScriptBlock {{ Stop-Service -Name Spooler -Force; Set-Service -Name Spooler -StartupType Disabled }}
$ADS.after = {read}
$ADS.compliant = ($ADS.after -eq 'Stopped/Disabled')
"""
        rollback = f"""
$Target = {host}
$Start = {start_q}
Invoke-Command -ComputerName $Target -ScriptBlock {{ param($t) Set-Service -Name Spooler -StartupType $t; Start-Service -Name Spooler }} -ArgumentList $Start
$ADS.after = {read}
$ADS.compliant = $true
"""
        verify = f"""
$Target = {host}
$ADS.after = {read}
$ADS.compliant = ($ADS.after -eq 'Stopped/Disabled')
"""
        title = f"Désactiver le spouleur d'impression sur {obj.name}"
        return RemediationStep(
            title=title, risk="low",
            script=wrap("remediation", self.id, title, obj.details["hostname"], body, modules=(), pin_server=False),
            rollback_script=wrap("rollback", self.id, "Rollback: " + title, obj.details["hostname"], rollback, modules=(), pin_server=False),
            verification_script=wrap("verification", self.id, "Verify: " + title, obj.details["hostname"], verify, modules=(), pin_server=False),
            prerequisites=["Vérifier que le DC n'héberge aucune file d'impression.", "WinRM accessible.",
                           "Méthode durable : GPO « Services système > Spouleur d'impression = Désactivé » sur l'OU Domain Controllers."],
            explanation=[{"command": "Stop-Service Spooler -Force", "explanation": "Arrête immédiatement le service."},
                         {"command": "Set-Service Spooler -StartupType Disabled", "explanation": "Empêche son redémarrage."}],
            changes=[{"object": obj.details["hostname"], "attribute": "Spooler", "before": obj.current_value, "after": "Stopped / Disabled"}])


@register
class MachineAccountQuota(Check):
    id = "ADS-AUTH-005"
    title = "Les utilisateurs peuvent joindre des ordinateurs au domaine"
    category = "ldap_auth"
    severity = "medium"
    description = "ms-DS-MachineAccountQuota > 0 : tout utilisateur authentifié peut créer des comptes ordinateurs."
    technical_details = "Valeur par défaut 10. Un compte machine contrôlé par l'attaquant est un prérequis de nombreuses attaques (RBCD, noPac, relais Kerberos)."
    risk = "Création de comptes machines utilisables pour l'élévation de privilèges."
    business_risk = "Facilite la compromission du domaine par tout employé ou poste compromis."
    detection = "ms-DS-MachineAccountQuota de la tête de domaine > 0."
    recommendation = "Mettre la valeur à 0 et déléguer la jonction au domaine à un groupe dédié sur les OU cibles."
    references = [REF["maq"]]
    requires = ("domain",)
    collection_commands = ["Get-ADObject (Get-ADDomain).DistinguishedName -Properties ms-DS-MachineAccountQuota"]
    regression_risk = "Moyen : les techniciens joignant des postes sans délégation explicite ne le pourront plus."
    validation_procedure = "ms-DS-MachineAccountQuota = 0."

    def evaluate(self, ctx):
        v = ctx.domain.machine_account_quota
        if v is None:
            return CheckOutcome("not_evaluated", message="Attribut ms-DS-MachineAccountQuota non collecté.")
        if v > 0:
            return CheckOutcome("fail", [ObjectFinding(name=ctx.domain_name, object_type="domain",
                                                       distinguished_name=ctx.domain.distinguished_name,
                                                       attribute="ms-DS-MachineAccountQuota", current_value=v, recommended_value=0)])
        return CheckOutcome("pass")

    def remediation(self, obj, ctx):
        dn = q(obj.distinguished_name or "", "dn")
        old = int(obj.current_value)
        cap = "(Get-ADObject -Server $Server -Identity $Identity -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota'"
        body = f"""
$Identity = {dn}
$ADS.before = {cap}
Set-ADObject -Server $Server -Identity $Identity -Replace @{{ 'ms-DS-MachineAccountQuota' = 0 }}
$ADS.after = {cap}
$ADS.compliant = ($ADS.after -eq 0)
"""
        rollback = f"""
$Identity = {dn}
Set-ADObject -Server $Server -Identity $Identity -Replace @{{ 'ms-DS-MachineAccountQuota' = {old} }}
$ADS.after = {cap}
$ADS.compliant = $true
"""
        verify = f"""
$Identity = {dn}
$ADS.after = {cap}
$ADS.compliant = ($ADS.after -eq 0)
"""
        title = "Mettre ms-DS-MachineAccountQuota à 0"
        return RemediationStep(
            title=title, risk="medium",
            script=wrap("remediation", self.id, title, obj.distinguished_name, body),
            rollback_script=wrap("rollback", self.id, "Rollback: " + title, obj.distinguished_name, rollback),
            verification_script=wrap("verification", self.id, "Verify: " + title, obj.distinguished_name, verify),
            prerequisites=["Déléguer d'abord « Créer des objets ordinateur » sur les OU de postes au groupe des techniciens habilités."],
            explanation=[{"command": "Set-ADObject <domaine> -Replace @{'ms-DS-MachineAccountQuota' = 0}",
                          "explanation": "Retire aux utilisateurs standards le droit implicite de créer jusqu'à N comptes ordinateurs."}],
            changes=[{"object": obj.distinguished_name, "attribute": "ms-DS-MachineAccountQuota", "before": old, "after": 0}])


@register
class NoLmHash(Check):
    id = "ADS-AUTH-006"
    title = "Stockage des hashs LM autorisé sur des contrôleurs de domaine"
    category = "ldap_auth"
    severity = "medium"
    description = "NoLMHash vaut explicitement 0 : le hash LM des nouveaux mots de passe est stocké."
    technical_details = LSA + r"\NoLMHash. Absent = 1 (défaut depuis Windows Server 2008). Le hash LM est cassable instantanément."
    risk = "Récupération des mots de passe en cas d'extraction de la base NTDS."
    business_risk = "Compromission massive des comptes après une fuite de NTDS.dit."
    detection = "NoLMHash = 0 sur un DC joignable."
    recommendation = "Remettre NoLMHash à 1 par GPO puis faire changer les mots de passe concernés."
    references = [REF["ntlm"]]
    requires = ("domain_controllers",)
    collection_commands = [HOST_CMD]
    regression_risk = "Très faible."
    validation_procedure = "NoLMHash = 1 (ou absent)."

    def evaluate(self, ctx):
        evaluated, unknown = _hosts(ctx)
        objs = []
        for dc in evaluated:
            if not dc.host.registry_ok:
                unknown.append(dc.name)
                continue
            if dc.host.registry.NoLMHash == 0:
                objs.append(dc_obj(dc, "NoLMHash", 0, 1, raw_value=0))
        return _outcome(objs, [d for d in evaluated if d.name not in unknown], unknown)

    def remediation(self, obj, ctx):
        return dc_registry_step(self.id, dc_host=obj.details["hostname"], key=LSA, value_name="NoLMHash", value=1,
                                title=f"Interdire le stockage des hashs LM sur {obj.name}", risk="low", prerequisites=[],
                                current=0, gpo_setting="Sécurité réseau : ne pas stocker de valeurs de hachage LAN Manager = Activé",
                                why="NoLMHash = 1 : aucun hash LM ne sera stocké lors des prochains changements de mot de passe.")
