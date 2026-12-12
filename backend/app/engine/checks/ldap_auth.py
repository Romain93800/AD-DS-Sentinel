"""C. LDAP et authentification (paramètres effectifs des contrôleurs de domaine)."""
from __future__ import annotations

from ...collector.snapshot import DomainController
from ...powershell.literals import q
from ...powershell.templates import wrap
from ..base import AnalysisContext, Check, CheckOutcome, ObjectFinding, RemediationStep
from ..registry import register
from ._common import REF, dc_registry_step, dsheuristics_step, remove_group_member_step

NTDS = r"HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters"
LSA = r"HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
SRV = r"HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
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


# --------------------------------------------------------------------------- dSHeuristics (forest-wide)
DSH_CMD = "Get-ADObject 'CN=Directory Service,CN=Windows NT,CN=Services,<ConfigurationNC>' -Properties dSHeuristics"
DSH_TECH = ("Attribut dSHeuristics de CN=Directory Service,CN=Windows NT,CN=Services,<Configuration> (MS-ADTS 6.1.1.2.4.1.2) : "
            "chaîne dont chaque caractère active un comportement de l'annuaire pour toute la forêt.")


class _DsHeuristicsCheck(Check):
    """One dSHeuristics character (1-based ``position``) holding a non-default, weakening value."""
    category = "ldap_auth"
    requires = ("domain",)
    collection_commands = [DSH_CMD]
    references = [REF["anonymous_ldap"]]
    position: int
    fix_title: str = ""
    fix_why: str = ""
    fix_risk = "medium"
    fix_prerequisites: list[str] = []

    def is_bad(self, char: str) -> bool:
        return char != "0"

    def evaluate(self, ctx):
        d = ctx.domain
        h = d.ds_heuristics or ""
        if len(h) >= self.position and self.is_bad(h[self.position - 1]):
            dn = f"CN=Directory Service,CN=Windows NT,CN=Services,{d.configuration_dn}" if d.configuration_dn else None
            obj = ObjectFinding(name="Directory Service", object_type="configuration", distinguished_name=dn,
                                attribute=f"dSHeuristics (caractère {self.position})", current_value=h,
                                recommended_value=h[:self.position - 1] + "0" + h[self.position:],
                                details={"position": self.position, "char": h[self.position - 1]})
            return CheckOutcome("fail", [obj])
        return CheckOutcome("pass", evidence={"dSHeuristics": h or None, "position": self.position})

    def remediation(self, obj, ctx):
        return dsheuristics_step(self.id, obj, position=self.position, title=self.fix_title, why=self.fix_why,
                                 risk=self.fix_risk, prerequisites=list(self.fix_prerequisites))


@register
class AnonymousNspi(_DsHeuristicsCheck):
    id = "ADS-LDP-004"
    title = "Accès NSPI anonyme autorisé (dSHeuristics)"
    severity = "medium"
    position = 8
    description = "Le 8e caractère de dSHeuristics (fAllowAnonNSPI) est différent de 0 : les appels anonymes à l'interface RPC NSPI sont acceptés."
    technical_details = DSH_TECH + " fAllowAnonNSPI (position 8) : toute valeur autre que « 0 » autorise un bind NSPI anonyme (carnet d'adresses)."
    risk = "Énumération anonyme des utilisateurs et de leurs attributs via le protocole de carnet d'adresses (MS-NSPI)."
    business_risk = "Reconnaissance de l'organisation sans authentification."
    detection = "len(dSHeuristics) ≥ 8 ET dSHeuristics[8] ≠ '0'."
    recommendation = "Remettre le 8e caractère à 0."
    regression_risk = "Faible : seuls d'anciens clients de messagerie non authentifiés utilisaient ce mode."
    validation_procedure = "Le 8e caractère de dSHeuristics vaut 0 (ou la chaîne est plus courte)."
    fix_title = "Interdire l'accès NSPI anonyme (dSHeuristics)"
    fix_why = "Remet fAllowAnonNSPI à 0 : seuls les clients authentifiés peuvent ouvrir une session NSPI."


@register
class DoListObject(_DsHeuristicsCheck):
    id = "ADS-LDP-005"
    title = "Mode de visibilité « List Object » activé (dSHeuristics)"
    severity = "low"
    position = 3
    description = "Le 3e caractère de dSHeuristics (fDoListObject) vaut 1 : la permission « List Object » est évaluée objet par objet."
    technical_details = DSH_TECH + (" fDoListObject (position 3) = « 1 » active l'évaluation du droit List Object. Ce mode, rarement utilisé, "
                                    "masque des objets aux comptes non autorisés et complique la lecture des délégations ; il est souvent hérité "
                                    "d'une tentative de « cacher » des objets plutôt que de les protéger.")
    risk = "Délégations difficiles à auditer ; des objets peuvent être invisibles aux outils d'administration et d'audit."
    business_risk = "Angles morts dans la supervision de l'annuaire."
    detection = "len(dSHeuristics) ≥ 3 ET dSHeuristics[3] = '1'."
    recommendation = "Vérifier si une délégation repose sur ce mode ; sinon remettre le caractère à 0."
    regression_risk = "Moyen : des objets jusque-là masqués redeviennent visibles aux utilisateurs authentifiés."
    validation_procedure = "Le 3e caractère de dSHeuristics vaut 0."
    fix_title = "Désactiver le mode List Object (dSHeuristics)"
    fix_why = "Remet fDoListObject à 0 : la visibilité des objets redevient régie par les permissions de lecture standard."
    fix_prerequisites = ["Identifier les OU ou objets volontairement masqués par ce mode et valider avec leurs propriétaires qu'ils peuvent redevenir visibles."]

    def is_bad(self, char):
        return char == "1"


@register
class UniquenessDisabled(_DsHeuristicsCheck):
    id = "ADS-LDP-006"
    title = "Contrôle d'unicité des UPN/SPN désactivé (dSHeuristics)"
    severity = "medium"
    position = 21
    description = "Le 21e caractère de dSHeuristics (DoNotVerifyUPNAndOrSPNUniqueness) désactive la vérification d'unicité des UPN et/ou SPN."
    technical_details = DSH_TECH + (" Position 21 (AD DS) : bit 0 = pas de contrôle d'unicité UPN, bit 1 = pas de contrôle SPN, bit 2 = pas de "
                                    "contrôle des alias SPN. Depuis novembre 2021, les DC refusent les doublons par défaut.")
    risk = "Des UPN ou SPN en double permettent des usurpations Kerberos (ticket émis pour le mauvais compte) et des conflits d'authentification."
    business_risk = "Usurpation d'identité de services ou d'utilisateurs."
    detection = "len(dSHeuristics) ≥ 21 ET dSHeuristics[21] ≠ '0'."
    recommendation = "Rechercher les doublons existants (setspn -X, recherche d'UPN), les corriger, puis remettre le caractère à 0."
    regression_risk = "Moyen : les créations ou modifications introduisant un doublon seront refusées."
    validation_procedure = "Le 21e caractère de dSHeuristics vaut 0 ; setspn -X ne retourne aucun doublon."
    fix_title = "Réactiver le contrôle d'unicité UPN/SPN (dSHeuristics)"
    fix_why = "Remet le caractère 21 à 0 : le DC refuse à nouveau les UPN et SPN en double."
    fix_prerequisites = ["Corriger d'abord les doublons existants : setspn -X -F (SPN) et recherche des userPrincipalName identiques."]


# --------------------------------------------------------------------------- Pre-Windows 2000 Compatible Access
PREWIN_TECH = ("Le groupe intégré « Accès compatible pré-Windows 2000 » (S-1-5-32-554) dispose de droits de lecture étendus sur les "
               "utilisateurs, groupes et la racine du domaine.")


class _PreWin2000Check(Check):
    category = "ldap_auth"
    requires = ("privileged_groups",)
    collection_commands = ["Get-ADGroup S-1-5-32-554 -Properties member"]
    references = [{"title": "Pre-Windows 2000 Compatible Access - Active Directory security groups (Microsoft Learn)",
                   "url": "https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-groups#pre-windows-2000-compatible-access"}]
    member_sids: dict[str, str] = {}

    def evaluate(self, ctx):
        g = ctx.groups_by_key.get("pre_windows_2000")
        if g is None:
            return CheckOutcome("not_evaluated", message="Groupe « Accès compatible pré-Windows 2000 » non collecté.")
        objs = [ObjectFinding(name=self.member_sids[m.sid], object_type=m.object_class or "foreignSecurityPrincipal",
                              distinguished_name=m.dn, sid=m.sid, attribute=f"membre de {g.name}", current_value="membre direct",
                              recommended_value="non membre", details={"group_dn": g.dn, "group_name": g.name})
                for m in g.direct_members if m.sid in self.member_sids]
        return CheckOutcome("fail" if objs else "pass", objs, evidence={"members": [m.sid or m.dn for m in g.direct_members]})

    def remediation(self, obj, ctx):
        return remove_group_member_step(self.id, group_dn=obj.details["group_dn"], group_name=obj.details["group_name"],
                                        member_dn=obj.distinguished_name or "", member_name=obj.name, risk=self.fix_risk,
                                        prerequisites=list(self.prerequisites),
                                        why="Retire le principal du groupe : il perd les droits de lecture hérités de la compatibilité pré-Windows 2000.")

    fix_risk = "medium"


@register
class PreWin2000Anonymous(_PreWin2000Check):
    id = "ADS-LDP-007"
    title = "Accès anonyme via le groupe « pré-Windows 2000 »"
    severity = "high"
    member_sids = {"S-1-5-7": "ANONYMOUS LOGON", "S-1-1-0": "Everyone"}
    description = "Anonymous Logon ou Everyone est membre du groupe « Accès compatible pré-Windows 2000 »."
    technical_details = PREWIN_TECH + " Si Anonymous Logon (ou Everyone avec EveryoneIncludesAnonymous) en est membre, une session anonyme peut lire l'annuaire."
    risk = "Énumération anonyme des comptes, groupes et de leur appartenance (null session), préalable à la pulvérisation de mots de passe."
    business_risk = "Reconnaissance complète de l'organisation sans aucun identifiant."
    detection = "Membre direct de S-1-5-32-554 ayant le SID S-1-5-7 (Anonymous Logon) ou S-1-1-0 (Everyone)."
    recommendation = "Retirer Anonymous Logon et Everyone du groupe."
    prerequisites = ["Vérifier qu'aucune application historique (serveurs RAS NT4, anciens NAS) n'interroge l'annuaire anonymement.",
                     "Le changement s'applique aux nouvelles sessions."]
    regression_risk = "Faible à moyen : applications très anciennes reposant sur des sessions anonymes."
    validation_procedure = "Le groupe ne contient plus ni S-1-5-7 ni S-1-1-0."


@register
class PreWin2000AuthenticatedUsers(_PreWin2000Check):
    id = "ADS-LDP-008"
    title = "« Utilisateurs authentifiés » membre du groupe « pré-Windows 2000 »"
    severity = "low"
    fix_risk = "medium"
    member_sids = {"S-1-5-11": "Authenticated Users"}
    description = "Authenticated Users est membre du groupe « Accès compatible pré-Windows 2000 »."
    technical_details = PREWIN_TECH + " Avec Authenticated Users, tout compte (y compris un compte ordinateur créé grâce au MachineAccountQuota) hérite de ces lectures étendues."
    risk = "Lecture d'attributs normalement restreints (ex. appartenances, informations de comptes) par n'importe quel compte du domaine."
    business_risk = "Facilite la cartographie de l'annuaire par un attaquant disposant d'un compte quelconque."
    detection = "Membre direct de S-1-5-32-554 ayant le SID S-1-5-11."
    recommendation = "Retirer Authenticated Users du groupe après avoir vérifié la compatibilité des applications."
    prerequisites = ["Tester en préproduction : certaines applications (anciens serveurs RAS/IAS, NAS, outils d'annuaire) lisent des attributs via ce groupe.",
                     "Le changement s'applique aux nouvelles sessions."]
    regression_risk = "Moyen : applications lisant des attributs utilisateur sous un compte non privilégié."
    validation_procedure = "Le groupe ne contient plus S-1-5-11."


# --------------------------------------------------------------------------- anonymous sessions on DCs
NULL_SESSION_VALUES = (
    # (registry value, key, bad predicate, recommended, default, GPO setting)
    ("RestrictAnonymousSAM", LSA, lambda v: v == 0, 1, 1,
     "Accès réseau : ne pas autoriser l'énumération anonyme des comptes SAM = Activé"),
    ("EveryoneIncludesAnonymous", LSA, lambda v: v == 1, 0, 0,
     "Accès réseau : les autorisations Tout le monde s'appliquent aux utilisateurs anonymes = Désactivé"),
    ("RestrictNullSessAccess", SRV, lambda v: v == 0, 1, 1,
     "Accès réseau : restreindre l'accès anonyme aux canaux nommés et aux partages = Activé"),
)


@register
class NullSessions(Check):
    id = "ADS-AUTH-007"
    title = "Sessions anonymes (null sessions) autorisées sur des contrôleurs de domaine"
    category = "ldap_auth"
    severity = "high"
    description = "Des paramètres de sécurité d'un DC autorisent l'énumération anonyme (SAM, canaux nommés, partages)."
    technical_details = ("Valeurs effectives : " + LSA + r"\RestrictAnonymousSAM (défaut 1), " + LSA + r"\EveryoneIncludesAnonymous (défaut 0), "
                         + SRV + r"\RestrictNullSessAccess (défaut 1). Une valeur absente vaut le défaut sûr.")
    risk = "Énumération anonyme des comptes et des partages via SMB/RPC (enum4linux, rpcclient), puis attaques ciblées."
    business_risk = "Reconnaissance de l'organisation sans identifiant."
    detection = "RestrictAnonymousSAM = 0 OU EveryoneIncludesAnonymous = 1 OU RestrictNullSessAccess = 0 sur un DC joignable."
    recommendation = "Restaurer les valeurs par défaut sûres via la GPO des contrôleurs de domaine (Options de sécurité > Accès réseau)."
    references = [{"title": "Network access: Do not allow anonymous enumeration of SAM accounts (Microsoft Learn)",
                   "url": "https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-access-do-not-allow-anonymous-enumeration-of-sam-accounts"}]
    requires = ("domain_controllers",)
    collection_commands = [HOST_CMD.replace("Get-SmbServerConfiguration", SRV + "; Get-SmbServerConfiguration")]
    regression_risk = "Faible : seules des applications très anciennes reposent sur les sessions anonymes."
    validation_procedure = "Relire les trois valeurs : RestrictAnonymousSAM = 1, EveryoneIncludesAnonymous = 0, RestrictNullSessAccess = 1."

    def evaluate(self, ctx):
        evaluated, unknown = _hosts(ctx)
        objs = []
        for dc in evaluated:
            if not dc.host.registry_ok:
                unknown.append(dc.name)
                continue
            for name, key, bad, rec, default, gpo in NULL_SESSION_VALUES:
                v = getattr(dc.host.registry, name)
                if v is not None and bad(v):
                    objs.append(dc_obj(dc, name, v, rec, raw_value=v, key=key, gpo=gpo))
        return _outcome(objs, [d for d in evaluated if d.name not in unknown], unknown)

    def remediation(self, obj, ctx):
        return dc_registry_step(self.id, dc_host=obj.details["hostname"], key=obj.details["key"], value_name=obj.attribute,
                                value=int(obj.recommended_value), title=f"Restreindre l'accès anonyme ({obj.attribute}) sur {obj.name}",
                                risk="low", prerequisites=["Vérifier qu'aucune application historique n'utilise de session anonyme vers ce DC."],
                                current=obj.details.get("raw_value"), gpo_setting=obj.details["gpo"],
                                why=f"Positionne {obj.attribute} = {obj.recommended_value}, valeur sûre par défaut de Windows Server.")


def service_disable_step(check_id: str, obj: ObjectFinding, service: str, *, prerequisites: list[str], gpo_hint: str) -> RemediationStep:
    """Stop and disable a Windows service on a DC through WinRM, restoring the previous start type on rollback."""
    host = q(obj.details["hostname"], "hostname")
    svc = q(service, "service")
    start = obj.details.get("start_type") or "Manual"
    start_q = q(start if start in ("Automatic", "Manual", "Disabled", "AutomaticDelayedStart") else "Manual", "service")
    read = ("Invoke-Command -ComputerName $Target -ScriptBlock { param($n) $s = Get-Service -Name $n; '{0}/{1}' -f $s.Status, $s.StartType } "
            "-ArgumentList $Service")
    body = f"""
$Target = {host}
$Service = {svc}
$ADS.before = {read}
Invoke-Command -ComputerName $Target -ScriptBlock {{ param($n) Stop-Service -Name $n -Force; Set-Service -Name $n -StartupType Disabled }} -ArgumentList $Service
$ADS.after = {read}
$ADS.compliant = ($ADS.after -eq 'Stopped/Disabled')
"""
    rollback = f"""
$Target = {host}
$Service = {svc}
$Start = {start_q}
Invoke-Command -ComputerName $Target -ScriptBlock {{ param($n, $t) Set-Service -Name $n -StartupType $t }} -ArgumentList $Service, $Start
$ADS.after = {read}
$ADS.compliant = $true
"""
    verify = f"""
$Target = {host}
$Service = {svc}
$ADS.after = {read}
$ADS.compliant = ($ADS.after -eq 'Stopped/Disabled')
"""
    title = f"Désactiver le service {service} sur {obj.name}"
    target = obj.details["hostname"]
    return RemediationStep(
        title=title, risk="low",
        script=wrap("remediation", check_id, title, target, body, modules=(), pin_server=False),
        rollback_script=wrap("rollback", check_id, "Rollback: " + title, target, rollback, modules=(), pin_server=False),
        verification_script=wrap("verification", check_id, "Verify: " + title, target, verify, modules=(), pin_server=False),
        prerequisites=prerequisites + ["WinRM accessible.", f"Méthode durable : {gpo_hint}"],
        explanation=[{"command": f"Stop-Service -Name {service} -Force", "explanation": "Arrête immédiatement le service."},
                     {"command": f"Set-Service -Name {service} -StartupType Disabled", "explanation": "Empêche son redémarrage."},
                     {"command": "Set-Service -StartupType <type précédent> (rollback)",
                      "explanation": "Le retour arrière restaure le type de démarrage d'origine (le service redémarrera à sa prochaine sollicitation)."}],
        changes=[{"object": target, "attribute": service, "before": obj.current_value, "after": "Stopped / Disabled"}])


@register
class WebClientOnDcs(Check):
    id = "ADS-AUTH-008"
    title = "Service WebClient présent et actif sur des contrôleurs de domaine"
    category = "ldap_auth"
    severity = "medium"
    description = "Le service WebClient (redirecteur WebDAV) est installé et non désactivé sur un DC."
    technical_details = ("Le redirecteur WebDAV permet de forcer une authentification du DC en HTTP vers une machine contrôlée "
                         "(coercition via chemin UNC « \\\\hôte@port\\... »). Contrairement au SMB, l'authentification HTTP peut être relayée vers LDAP.")
    risk = "Coercition d'authentification du DC puis relais NTLM vers LDAP/ADCS (prise de contrôle de comptes, RBCD, certificats)."
    business_risk = "Compromission du domaine depuis le réseau interne."
    detection = "Service WebClient présent ET (Running OU type de démarrage ≠ Disabled)."
    recommendation = "Désactiver le service WebClient sur les DC, ou désinstaller la fonctionnalité qui l'apporte (Expérience utilisateur / WebDAV)."
    references = [{"title": "WebClient service - Windows services security guidance (Microsoft Learn)",
                   "url": "https://learn.microsoft.com/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server"}]
    requires = ("domain_controllers",)
    collection_commands = [HOST_CMD.replace("Get-Service Spooler", "Get-CimInstance Win32_Service (Spooler, WebClient)")]
    regression_risk = "Faible : un DC n'a pas besoin d'accéder à des partages WebDAV."
    validation_procedure = "Service WebClient absent, ou arrêté avec StartType = Disabled."

    def evaluate(self, ctx):
        evaluated, unknown = _hosts(ctx)
        objs, ev = [], []
        for dc in evaluated:
            s = dc.host.webclient
            if s is None:
                unknown.append(dc.name)
                continue
            ev.append(dc)
            if (s.status or "").lower() == "absent":
                continue
            if (s.status or "").lower() == "running" or (s.start_type or "").lower() != "disabled":
                objs.append(dc_obj(dc, "WebClient", f"{s.status} / {s.start_type}", "Absent ou Stopped / Disabled", start_type=s.start_type))
        return _outcome(objs, ev, unknown)

    def remediation(self, obj, ctx):
        return service_disable_step(self.id, obj, "WebClient", prerequisites=["Vérifier qu'aucun outil d'administration du DC n'utilise WebDAV."],
                                    gpo_hint="GPO « Services système > WebClient = Désactivé » sur l'OU Domain Controllers.")


ADMINSD_EX_MASK = {0x1: "Account Operators", 0x2: "Server Operators", 0x4: "Print Operators", 0x8: "Backup Operators"}


@register
class AdminSdExMask(_DsHeuristicsCheck):
    id = "ADS-ACL-010"
    category = "permissions"
    title = "Groupes d'opérateurs exclus de la protection AdminSDHolder (dSHeuristics)"
    severity = "medium"
    position = 16
    description = "Le 16e caractère de dSHeuristics (dwAdminSDExMask) exclut un ou plusieurs groupes d'opérateurs de la protection SDProp."
    technical_details = DSH_TECH + (" dwAdminSDExMask (position 16) : chiffre hexadécimal dont les bits retirent de la protection AdminSDHolder "
                                    "Account Operators (1), Server Operators (2), Print Operators (4) et Backup Operators (8). "
                                    "Les membres de ces groupes, qui restent très privilégiés, voient alors leurs ACL régies par la délégation de leur OU.")
    risk = "Des comptes à privilèges élevés deviennent modifiables par les délégations de leur OU (réinitialisation de mot de passe, prise de contrôle)."
    business_risk = "Escalade vers des groupes capables de compromettre les contrôleurs de domaine."
    detection = "len(dSHeuristics) ≥ 16 ET dSHeuristics[16] ≠ '0'."
    recommendation = "Remettre le 16e caractère à 0 et, si besoin, vider plutôt les groupes d'opérateurs (ADS-PRV-004)."
    references = [REF["anonymous_ldap"], REF["adminsdholder"]]
    regression_risk = "Faible : SDProp protégera à nouveau les membres de ces groupes (héritage désactivé sur leurs comptes)."
    validation_procedure = "Le 16e caractère de dSHeuristics vaut 0."
    fix_title = "Rétablir la protection AdminSDHolder des groupes d'opérateurs (dSHeuristics)"
    fix_why = "Remet dwAdminSDExMask à 0 : SDProp protège de nouveau les quatre groupes d'opérateurs."

    def evaluate(self, ctx):
        out = super().evaluate(ctx)
        for o in out.objects:
            try:
                mask = int(o.details["char"], 16)
            except ValueError:
                continue
            o.details["excluded_groups"] = [n for bit, n in ADMINSD_EX_MASK.items() if mask & bit]
            # current_value must stay the raw dSHeuristics string: the remediation re-validates and compares it
            o.attribute = f"dSHeuristics (caractère 16 – exclus : {', '.join(o.details['excluded_groups']) or '?'})"
        return out


@register
class PreWin2000Other(_PreWin2000Check):
    id = "ADS-LDP-009"
    title = "Membres non standard dans le groupe « pré-Windows 2000 »"
    severity = "low"
    description = "Le groupe « Accès compatible pré-Windows 2000 » contient d'autres membres que ses membres par défaut."
    technical_details = PREWIN_TECH + (" Son contenu par défaut est Authenticated Users (ou Anonymous Logon / Everyone en mode compatibilité, traités par "
                                       "ADS-LDP-007/008). Tout autre membre (Domain Users, comptes, ordinateurs) élargit sans nécessité ces lectures.")
    risk = "Lectures étendues accordées à des principaux non prévus, souvent lors de migrations anciennes."
    business_risk = "Exposition d'informations de l'annuaire."
    detection = "Membre direct du groupe autre que S-1-5-11, S-1-5-7 et S-1-1-0."
    recommendation = "Retirer les membres non nécessaires."
    prerequisites = ["Vérifier pourquoi ce membre a été ajouté (application ancienne, migration NT4)."]
    regression_risk = "Faible."
    validation_procedure = "Le groupe ne contient plus que ses membres par défaut."

    def evaluate(self, ctx):
        g = ctx.groups_by_key.get("pre_windows_2000")
        if g is None:
            return CheckOutcome("not_evaluated", message="Groupe « Accès compatible pré-Windows 2000 » non collecté.")
        default = {"S-1-5-11", "S-1-5-7", "S-1-1-0"}
        objs = [ObjectFinding(name=m.name or m.dn.split(",")[0][3:], object_type=m.object_class or "unknown", distinguished_name=m.dn,
                              sid=m.sid, attribute=f"membre de {g.name}", current_value="membre direct", recommended_value="non membre",
                              details={"group_dn": g.dn, "group_name": g.name})
                for m in g.direct_members if m.sid not in default]
        return CheckOutcome("fail" if objs else "pass", objs)
