"""Regenerate docs/CHECKS.md and docs/PINGCASTLE_COVERAGE.md from the check registry.

Usage (from the project root):  .venv/bin/python scripts/gen_docs.py

PingCastle rule list: public "Health Check rules" page (2024-11-13, engine 3.3.0.1, 186 rules), plus the
rules announced in the 4.1.2.0 release notes. Rule titles are paraphrased.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.engine.base import CATEGORIES  # noqa: E402
from app.engine.registry import all_checks  # noqa: E402

# PingCastle rule -> (AD Sentinel checks, "full" | "partial", note). Absent from the map = not covered.
COVERAGE: dict[str, tuple[tuple[str, ...], str, str]] = {
    # Stale objects
    "S-PwdLastSet-45": (("ADS-INF-013",), "partial", "seuil configurable (90 j par défaut)"),
    "S-PwdLastSet-90": (("ADS-INF-013",), "full", ""),
    "S-DC-Inactive": (("ADS-INF-015",), "full", ""),
    "S-PwdLastSet-DC": (("ADS-INF-014",), "full", ""),
    "S-Inactive": (("ADS-ACC-001",), "full", ""),
    "S-C-Inactive": (("ADS-INF-012",), "full", ""),
    "S-DC-SubnetMissing": (("ADS-INF-011",), "partial", "sous-réseaux sans site ; l'adresse IP des DC n'est pas rapprochée des sous-réseaux"),
    "S-C-PrimaryGroup": (("ADS-ACC-012",), "full", ""),
    "S-PrimaryGroup": (("ADS-ACC-012",), "full", ""),
    "S-Reversible": (("ADS-ACC-004",), "full", ""),
    "S-C-Reversible": (("ADS-ACC-013",), "full", ""),
    "S-NoPreAuth": (("ADS-KRB-001",), "full", ""),
    "S-NoPreAuthAdmin": (("ADS-KRB-001",), "full", "sévérité relevée pour les comptes privilégiés"),
    "S-PwdNotRequired": (("ADS-ACC-003",), "full", ""),
    "S-PwdNeverExpires": (("ADS-ACC-011", "ADS-ACC-002"), "full", ""),
    "S-SIDHistory": (("ADS-ACC-009",), "full", ""),
    "S-FunctionalLevel1": (("ADS-INF-003",), "full", ""),
    "S-FunctionalLevel3": (("ADS-INF-003",), "full", ""),
    "S-FunctionalLevel4": (("ADS-INF-003",), "full", ""),
    **{r: (("ADS-INF-001",), "full", "") for r in ("S-DC-2000", "S-DC-2003", "S-DC-2008", "S-DC-2012")},
    **{r: (("ADS-INF-002",), "full", "") for r in ("S-OS-W10", "S-OS-2000", "S-OS-Win7", "S-OS-Win8", "S-OS-NT", "S-OS-2003",
                                                   "S-OS-2008", "S-OS-2012", "S-OS-Vista", "S-OS-XP")},
    "S-AesNotEnabled": (("ADS-KRB-009",), "full", ""),
    "S-DesEnabled": (("ADS-KRB-008",), "full", ""),
    "S-SMB-v1": (("ADS-AUTH-002",), "full", ""),
    "S-OldNtlm": (("ADS-AUTH-001", "ADS-GPO-010"), "full", ""),
    "S-ADRegistration": (("ADS-AUTH-005",), "full", ""),
    "S-Duplicate": (("ADS-ACC-015",), "full", ""),
    "S-DC-NotUpdated": (("ADS-INF-008",), "full", ""),
    "S-WSUS-HTTP": (("ADS-GPO-018",), "full", ""),
    # Privileged accounts
    "P-Delegated": (("ADS-ACC-007",), "full", ""),
    "P-Kerberoasting": (("ADS-KRB-002",), "full", ""),
    "P-AdminPwdTooOld": (("ADS-PRV-010", "ADS-ACC-008"), "full", ""),
    "P-ProtectedUsers": (("ADS-PRV-012",), "full", ""),
    "P-DCOwner": (("ADS-ACL-008",), "full", ""),
    "P-DangerousExtendedRight": (("ADS-ACL-005",), "partial", "droits étendus dangereux sur les OU ; pas d'analyse exhaustive de chaque droit étendu"),
    "P-DsHeuristicsDoListObject": (("ADS-LDP-005",), "full", ""),
    "P-DNSAdmin": (("ADS-PRV-007",), "full", ""),
    "P-ExchangeAdminSDHolder": (("ADS-ACL-003",), "partial", "toute ACE dangereuse sur AdminSDHolder, sans identification spécifique d'Exchange"),
    "P-DelegationGPOData": (("ADS-GPO-002", "ADS-GPO-003", "ADS-ACL-006"), "full", ""),
    "P-DsHeuristicsAdminSDExMask": (("ADS-ACL-010",), "full", ""),
    "P-LoginDCEveryone": (("ADS-GPO-012",), "full", ""),
    "P-Inactive": (("ADS-ACC-005",), "full", ""),
    "P-AdminLogin": (("ADS-PRV-011",), "full", ""),
    "P-AdminNum": (("ADS-PRV-001",), "full", ""),
    "P-OperatorsEmpty": (("ADS-PRV-004",), "full", ""),
    "P-DelegationEveryone": (("ADS-ACL-001", "ADS-ACL-005"), "partial", "racine du domaine et OU"),
    "P-DelegationDCt2a4d": (("ADS-KRB-004", "ADS-KRB-005"), "full", ""),
    "P-DelegationDCa2d2": (("ADS-KRB-005",), "full", ""),
    "P-DelegationDCsourcedeleg": (("ADS-KRB-006",), "full", ""),
    "P-UnconstrainedDelegation": (("ADS-KRB-003",), "full", ""),
    "P-SchemaAdmin": (("ADS-PRV-002",), "full", ""),
    "P-RecycleBin": (("ADS-INF-005",), "full", ""),
    "P-ServiceDomainAdmin": (("ADS-PRV-005",), "full", ""),
    "P-TrustedCredManAccessPrivilege": (("ADS-GPO-011",), "partial", "signalé quand accordé à un groupe large"),
    "P-PrivilegeEveryone": (("ADS-GPO-011",), "full", ""),
    "P-ControlPathIndirectEveryone": (("ADS-ACL-009",), "partial", "contrôle déclaré, non implémenté (analyse de graphe)"),
    "P-ControlPathIndirectMany": (("ADS-ACL-009",), "partial", "contrôle déclaré, non implémenté (analyse de graphe)"),
    # Trusts
    "T-Downlevel": (("ADS-INF-017",), "full", ""),
    "T-AlgsAES": (("ADS-INF-019",), "full", ""),
    "T-SIDFiltering": (("ADS-INF-004",), "full", ""),
    "T-SIDHistorySameDomain": (("ADS-ACC-009",), "full", ""),
    "T-SIDHistoryDangerous": (("ADS-ACC-009",), "full", "sévérité critique si SID privilégié"),
    "T-SIDHistoryUnknownDomain": (("ADS-ACC-009",), "partial", "signalé, sans distinguer les domaines disparus"),
    "T-TGTDelegation": (("ADS-INF-018",), "full", ""),
    "T-Inactive": (("ADS-INF-020",), "full", ""),
    # Anomalies
    "A-AuditPowershell": (("ADS-GPO-007",), "full", ""),
    "A-NotEnoughDC": (("ADS-INF-016",), "full", ""),
    **{r: (("ADS-PKI-006",), "full", "") for r in ("A-MD2IntermediateCert", "A-MD4IntermediateCert", "A-MD5IntermediateCert",
                                                    "A-SHA1IntermediateCert")},
    **{r: (("ADS-PKI-006",), "full", "racines, AIA, NTAuth et autorités d'entreprise")
       for r in ("A-WeakRSARootCert2", "A-WeakRSARootCert", "A-MD2RootCert", "A-MD4RootCert", "A-MD5RootCert", "A-SHA1RootCert",
                 "A-CertWeakDSA", "A-CertWeakRsaComponent")},
    "A-CertTempCustomSubject": (("ADS-PKI-001",), "full", ""),
    "A-CertTempNoSecurity": (("ADS-PKI-005",), "full", ""),
    "A-CertEnrollHttp": (("ADS-PKI-008",), "partial", "contrôle déclaré, non implémenté (sonde du serveur CA)"),
    "A-CertTempAnyone": (("ADS-PKI-004",), "full", ""),
    "A-CertEnrollChannelBinding": (("ADS-PKI-008",), "partial", "contrôle déclaré, non implémenté"),
    "A-CertTempAgent": (("ADS-PKI-003",), "full", ""),
    "A-CertTempAnyPurpose": (("ADS-PKI-002",), "full", ""),
    "A-Krbtgt": (("ADS-KRB-007",), "full", ""),
    "A-MembershipEveryone": (("ADS-GPO-013",), "partial", "groupes restreints (GptTmpl) ; les préférences Groups.xml ne sont pas analysées"),
    "A-LMHashAuthorized": (("ADS-GPO-008", "ADS-AUTH-006"), "full", ""),
    "A-DnsZoneUpdate1": (("ADS-INF-010",), "full", ""),
    "A-DnsZoneUpdate2": (("ADS-INF-010",), "full", ""),
    "A-NoGPOLLMNR": (("ADS-GPO-006",), "full", ""),
    "A-NTFRSOnSysvol": (("ADS-INF-006",), "full", ""),
    "A-DCLdapSign": (("ADS-LDP-001",), "full", ""),
    "A-DCLdapsChannelBinding": (("ADS-LDP-002",), "full", ""),
    "A-SMB2SignatureNotEnabled": (("ADS-AUTH-003",), "full", ""),
    "A-SMB2SignatureNotRequired": (("ADS-AUTH-003",), "full", ""),
    "A-LDAPSigningDisabled": (("ADS-GPO-015",), "full", ""),
    "A-HardenedPaths": (("ADS-GPO-017",), "full", ""),
    "A-ProtectedUsers": (("ADS-PRV-012",), "full", ""),
    "A-LAPS-Not-Installed": (("ADS-INF-009",), "full", ""),
    "A-DCRefuseComputerPwdChange": (("ADS-INF-021",), "full", ""),
    "A-DC-Spooler": (("ADS-AUTH-004",), "full", ""),
    "A-DC-WebClient": (("ADS-AUTH-008",), "full", ""),
    "A-ReversiblePwd": (("ADS-GPO-009",), "full", ""),
    "A-UnixPwd": (("ADS-ACC-006",), "full", ""),
    "A-PwdGPO": (("ADS-GPO-001",), "full", ""),
    "A-DsHeuristicsAllowAnonNSPI": (("ADS-LDP-004",), "full", ""),
    "A-DsHeuristicsAnonymous": (("ADS-LDP-003",), "full", ""),
    "A-AnonymousAuthorizedGPO": (("ADS-GPO-014",), "full", ""),
    "A-PreWin2000Anonymous": (("ADS-LDP-007",), "full", ""),
    "A-DsHeuristicsDoNotVerifyUniqueness": (("ADS-LDP-006",), "full", ""),
    "A-PreWin2000AuthenticatedUsers": (("ADS-LDP-008",), "full", ""),
    "A-NullSession": (("ADS-AUTH-007",), "partial", "configuration des DC lue dans le registre, sans test réseau anonyme"),
    "A-AdminSDHolder": (("ADS-ACC-014",), "full", ""),
    "A-LimitBlankPasswordUse": (("ADS-GPO-016",), "full", ""),
    "A-MinPwdLen": (("ADS-GPO-005",), "full", ""),
    "A-Guest": (("ADS-ACC-010",), "full", ""),
    # lot 4
    "P-DelegationKrbtgt": (("ADS-KRB-010", "ADS-KRB-006"), "full", ""),
    "A-UpnSamCollision": (("ADS-ACC-016",), "full", ""),
    "A-DnsHostnameMismatch": (("ADS-ACC-017",), "full", ""),
    "A-LAPS-Joined-Computers": (("ADS-ACC-018",), "full", ""),
    "P-AdminEmailOn": (("ADS-PRV-019",), "full", ""),
    "P-UnprotectedOU": (("ADS-ACL-011",), "full", ""),
    "A-PreWin2000Other": (("ADS-LDP-009",), "full", ""),
    "S-JavaSchema": (("ADS-INF-022",), "full", ""),
    "A-DnsZoneTransfert": (("ADS-INF-023",), "full", ""),
    "A-DnsZoneAUCreateChild": (("ADS-INF-024",), "full", ""),
    "P-LogonDenied": (("ADS-GPO-019",), "full", ""),
    "T-ScriptOutOfDomain": (("ADS-GPO-020",), "full", "scripts de GPO (scripts.ini, psscripts.ini) et attribut scriptPath"),
    "P-RODCRevealOnDemand": (("ADS-PRV-013",), "full", ""),
    "P-RODCAdminRevealed": (("ADS-PRV-014",), "full", ""),
    "P-RODCNeverReveal": (("ADS-PRV-015",), "full", ""),
    "P-RODCAllowedGroup": (("ADS-PRV-016",), "full", ""),
    "P-RODCDeniedGroup": (("ADS-PRV-017",), "full", ""),
    "P-RODCKrbtgtOrphan": (("ADS-PRV-018",), "full", ""),
    # lot 5
    "S-PwdLastSet-Cluster": (("ADS-INF-025",), "full", ""),
    "T-AzureADSSO": (("ADS-INF-026",), "full", ""),
    "A-SmartCardRequired": (("ADS-ACC-019",), "full", ""),
    "A-SmartCardPwdRotation": (("ADS-ACC-020",), "full", ""),
    "S-Domain$$$": (("ADS-ACC-021",), "full", ""),
    "P-DelegationKeyAdmin": (("ADS-ACL-012",), "full", ""),
    "P-ExchangePrivEsc": (("ADS-ACL-001",), "full", "WriteDacl d'un groupe Exchange sur la racine du domaine, contexte Exchange signalé"),
    "A-BackupMetadata": (("ADS-INF-027",), "full", ""),
    "A-AuditDC": (("ADS-GPO-021",), "partial", "12 sous-catégories essentielles ; précédence entre GPO non recalculée"),
    "P-DisplaySpecifier": (("ADS-GPO-022",), "full", ""),
    "P-DelegationLoginScript": (("ADS-GPO-023",), "full", ""),
    "P-DelegationFileDeployed": (("ADS-GPO-023",), "full", ""),
    "T-FileDeployedOutOfDomain": (("ADS-GPO-020",), "full", ""),
}

RULES = {
    "Objets obsolètes (Stale Objects)": [
        "S-PwdLastSet-Cluster", "S-PwdLastSet-45", "S-PwdLastSet-90", "S-DC-Inactive", "S-PwdLastSet-DC", "S-Inactive", "S-C-Inactive",
        "S-DC-SubnetMissing", "S-FirewallScript", "S-C-PrimaryGroup", "S-PrimaryGroup", "S-Reversible", "S-C-Reversible", "S-NoPreAuth",
        "S-NoPreAuthAdmin", "S-DefaultOUChanged", "S-PwdNotRequired", "S-PwdNeverExpires", "S-KerberosArmoring", "S-KerberosArmoringDC",
        "S-JavaSchema", "S-SIDHistory", "S-TerminalServicesGPO", "S-DefenderASR", "S-FolderOptions", "S-FunctionalLevel1",
        "S-FunctionalLevel3", "S-FunctionalLevel4", "S-DC-2000", "S-DC-2003", "S-DC-2008", "S-DC-2012", "S-OS-W10", "S-OS-2000",
        "S-OS-Win7", "S-OS-Win8", "S-OS-NT", "S-OS-2003", "S-OS-2008", "S-OS-2012", "S-OS-Vista", "S-OS-XP", "S-AesNotEnabled",
        "S-DesEnabled", "S-SMB-v1", "S-OldNtlm", "S-DCRegistration", "S-ADRegistration", "S-ADRegistrationSchema", "S-Duplicate",
        "S-Vuln-MS14-068", "S-Vuln-MS17_010", "S-DC-NotUpdated", "S-WSUS-UserProxy", "S-WSUS-HTTP", "S-WSUS-NoPinning"],
    "Comptes privilégiés (Privileged Accounts)": [
        "P-Delegated", "P-Kerberoasting", "P-AdminPwdTooOld", "P-ProtectedUsers", "P-LogonDenied", "P-DisplaySpecifier", "P-DCOwner",
        "P-DangerousExtendedRight", "P-DsHeuristicsDoListObject", "P-DNSAdmin", "P-DNSDelegation", "P-DelegationLoginScript",
        "P-DelegationKeyAdmin", "P-ExchangePrivEsc", "P-ExchangeAdminSDHolder", "P-DelegationFileDeployed", "P-DelegationGPOData",
        "P-DsHeuristicsAdminSDExMask", "P-LoginDCEveryone", "P-RecoveryModeUnprotected", "P-Inactive", "P-AdminLogin", "P-AdminNum",
        "P-OperatorsEmpty", "P-AdminEmailOn", "P-ControlPathIndirectEveryone", "P-ControlPathIndirectMany", "P-DelegationEveryone",
        "P-UnkownDelegation", "P-DelegationDCt2a4d", "P-DelegationDCa2d2", "P-DelegationDCsourcedeleg", "P-UnconstrainedDelegation",
        "P-SchemaAdmin", "P-UnprotectedOU", "P-RecycleBin", "P-ServiceDomainAdmin", "P-TrustedCredManAccessPrivilege",
        "P-PrivilegeEveryone", "P-RODCRevealOnDemand", "P-RODCAdminRevealed", "P-RODCSYSVOLWrite", "P-RODCNeverReveal",
        "P-RODCAllowedGroup", "P-RODCDeniedGroup", "P-RODCKrbtgtOrphan"],
    "Approbations (Trusts)": [
        "T-Downlevel", "T-AlgsAES", "T-SIDFiltering", "T-SIDHistorySameDomain", "S-Domain$$$", "T-SIDHistoryDangerous",
        "T-SIDHistoryUnknownDomain", "T-FileDeployedOutOfDomain", "T-TGTDelegation", "T-ScriptOutOfDomain", "T-Inactive", "T-AzureADSSO"],
    "Anomalies": [
        "A-AuditPowershell", "A-AuditDC", "A-BackupMetadata", "A-NotEnoughDC", "A-WeakRSARootCert2", "A-CertWeakRsaComponent",
        "A-WeakRSARootCert", "A-CertWeakDSA", "A-MD2IntermediateCert", "A-MD4IntermediateCert", "A-MD5IntermediateCert",
        "A-SHA0IntermediateCert", "A-SHA1IntermediateCert", "A-MD2RootCert", "A-MD4RootCert", "A-MD5RootCert", "A-SHA0RootCert",
        "A-SHA1RootCert", "A-CertROCA", "A-CertTempCustomSubject", "A-CertTempNoSecurity", "A-CertEnrollHttp", "A-CertTempAnyone",
        "A-CertEnrollChannelBinding", "A-DCLdapsProtocol", "A-DCLdapsProtocolAdvanced", "A-WSUS-SslProtocol", "A-CertTempAgent",
        "A-CertTempAnyPurpose", "A-Krbtgt", "A-MembershipEveryone", "A-LMHashAuthorized", "A-DnsZoneAUCreateChild", "A-DnsZoneUpdate1",
        "A-DnsZoneUpdate2", "A-NoGPOLLMNR", "A-NTFRSOnSysvol", "A-DCLdapSign", "A-DCLdapsChannelBinding", "A-SMB2SignatureNotEnabled",
        "A-SMB2SignatureNotRequired", "A-LDAPSigningDisabled", "A-HardenedPaths", "A-SmartCardPwdRotation", "A-SmartCardRequired",
        "A-ProtectedUsers", "A-LAPS-Joined-Computers", "A-LAPS-Not-Installed", "A-DCRefuseComputerPwdChange", "A-DC-Spooler",
        "A-DC-WebClient", "A-DC-Coerce", "A-ReversiblePwd", "A-UnixPwd", "A-PwdGPO", "A-DsHeuristicsAllowAnonNSPI",
        "A-DsHeuristicsAnonymous", "A-AnonymousAuthorizedGPO", "A-PreWin2000Anonymous", "A-DnsZoneTransfert", "A-NoNetSessionHardening",
        "A-DsHeuristicsLDAPSecurity", "A-DsHeuristicsDoNotVerifyUniqueness", "A-PreWin2000AuthenticatedUsers", "A-PreWin2000Other",
        "A-RootDseAnonBinding", "A-NullSession", "A-AdminSDHolder", "A-LimitBlankPasswordUse", "A-MinPwdLen", "A-Guest",
        "A-NoServicePolicy"],
    "Ajoutées dans PingCastle 4.x (notes de version 4.1.2.0)": [
        "P-DelegationKrbtgt", "A-DnsHostnameMismatch", "A-UpnSamCollision", "(détection de faux changements de mot de passe, 2 règles)",
        "(collision Unicode de SPN « KerberLoss »)"],
}


def checks_md() -> str:
    checks = sorted(all_checks(), key=lambda c: (list(CATEGORIES).index(c.category), c.id))
    lines = ["# Catalogue des contrôles", "",
             "Généré par `scripts/gen_docs.py` depuis le registre (`app.engine.registry`). Chaque contrôle est une classe Python pure : "
             "snapshot → résultat. Un contrôle dont les données requises n'ont pas été collectées renvoie « non évalué », jamais « vulnérable » ni « conforme ».",
             "", "Statut : ✅ implémenté et couvert par les tests (labo vulnérable + labo durci) · ⛔ déclaré, non implémenté.", ""]
    cur = None
    for c in checks:
        if c.category != cur:
            cur = c.category
            lines += ["", f"## {CATEGORIES[cur]}", "", "| ID | Contrôle | Sévérité | Données requises | Statut |", "|---|---|---|---|---|"]
        lines.append(f"| {c.id} | {c.title} | {c.severity} | {', '.join(c.requires) or '—'} | {'✅' if c.implemented else '⛔ Non implémenté'} |")
    impl = sum(c.implemented for c in checks)
    lines += ["", f"**Total : {len(checks)} contrôles, {impl} implémentés.**", ""]
    return "\n".join(lines)


def coverage_md() -> str:
    known = {c.id: c for c in all_checks()}
    for rule, (ids, _, _) in COVERAGE.items():
        missing = [i for i in ids if i not in known]
        if missing:
            raise SystemExit(f"{rule}: contrôle inconnu {missing}")
    total = full = partial = 0
    body = []
    for section, rules in RULES.items():
        body += ["", f"## {section}", "", "| Règle PingCastle | Couverture | Contrôle(s) AD Sentinel | Remarque |", "|---|---|---|---|"]
        for r in rules:
            if r.startswith("("):
                body.append(f"| {r} | ❌ | — | règle récente, identifiant non publié sur la page des règles |")
                total += 1
                continue
            total += 1
            if r in COVERAGE:
                ids, kind, note = COVERAGE[r]
                if kind == "full":
                    full += 1
                else:
                    partial += 1
                mark = "✅ complète" if kind == "full" else "◐ partielle"
                body.append(f"| {r} | {mark} | {', '.join(ids)} | {note} |")
            else:
                body.append(f"| {r} | ❌ | — | |")
    head = ["# Couverture des règles PingCastle", "",
            "Généré par `scripts/gen_docs.py`. Référence : page publique des règles PingCastle (2024-11-13, moteur 3.3.0.1, 186 règles) "
            "complétée des règles annoncées dans les notes de version 4.1.2.0. Les intitulés des règles PingCastle ne sont pas reproduits.", "",
            f"**{full} règles couvertes complètement, {partial} partiellement, {total - full - partial} non couvertes, sur {total}.**", "",
            "Une couverture « partielle » signifie que le contrôle détecte le cœur du problème mais pas toutes ses variantes, "
            "ou qu'il est déclaré sans être encore implémenté (indiqué en remarque)."]
    return "\n".join(head + body) + "\n"


if __name__ == "__main__":
    (ROOT / "docs" / "CHECKS.md").write_text(checks_md(), encoding="utf-8")
    (ROOT / "docs" / "PINGCASTLE_COVERAGE.md").write_text(coverage_md(), encoding="utf-8")
    print((ROOT / "docs" / "PINGCASTLE_COVERAGE.md").read_text(encoding="utf-8").splitlines()[4])
