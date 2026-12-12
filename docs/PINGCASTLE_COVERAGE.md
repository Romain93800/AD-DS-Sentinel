# Couverture des règles PingCastle

Généré par `scripts/gen_docs.py`. Référence : page publique des règles PingCastle (2024-11-13, moteur 3.3.0.1, 186 règles) complétée des règles annoncées dans les notes de version 4.1.2.0. Les intitulés des règles PingCastle ne sont pas reproduits.

**147 règles couvertes complètement, 14 partiellement, 30 non couvertes, sur 191.**

Une couverture « partielle » signifie que le contrôle détecte le cœur du problème mais pas toutes ses variantes, ou qu'il est déclaré sans être encore implémenté (indiqué en remarque).

## Objets obsolètes (Stale Objects)

| Règle PingCastle | Couverture | Contrôle(s) AD Sentinel | Remarque |
|---|---|---|---|
| S-PwdLastSet-Cluster | ✅ complète | ADS-INF-025 |  |
| S-PwdLastSet-45 | ◐ partielle | ADS-INF-013 | seuil configurable (90 j par défaut) |
| S-PwdLastSet-90 | ✅ complète | ADS-INF-013 |  |
| S-DC-Inactive | ✅ complète | ADS-INF-015 |  |
| S-PwdLastSet-DC | ✅ complète | ADS-INF-014 |  |
| S-Inactive | ✅ complète | ADS-ACC-001 |  |
| S-C-Inactive | ✅ complète | ADS-INF-012 |  |
| S-DC-SubnetMissing | ◐ partielle | ADS-INF-011 | sous-réseaux sans site ; l'adresse IP des DC n'est pas rapprochée des sous-réseaux |
| S-FirewallScript | ❌ | — | |
| S-C-PrimaryGroup | ✅ complète | ADS-ACC-012 |  |
| S-PrimaryGroup | ✅ complète | ADS-ACC-012 |  |
| S-Reversible | ✅ complète | ADS-ACC-004 |  |
| S-C-Reversible | ✅ complète | ADS-ACC-013 |  |
| S-NoPreAuth | ✅ complète | ADS-KRB-001 |  |
| S-NoPreAuthAdmin | ✅ complète | ADS-KRB-001 | sévérité relevée pour les comptes privilégiés |
| S-DefaultOUChanged | ❌ | — | |
| S-PwdNotRequired | ✅ complète | ADS-ACC-003 |  |
| S-PwdNeverExpires | ✅ complète | ADS-ACC-011, ADS-ACC-002 |  |
| S-KerberosArmoring | ❌ | — | |
| S-KerberosArmoringDC | ❌ | — | |
| S-JavaSchema | ✅ complète | ADS-INF-022 |  |
| S-SIDHistory | ✅ complète | ADS-ACC-009 |  |
| S-TerminalServicesGPO | ❌ | — | |
| S-DefenderASR | ❌ | — | |
| S-FolderOptions | ❌ | — | |
| S-FunctionalLevel1 | ✅ complète | ADS-INF-003 |  |
| S-FunctionalLevel3 | ✅ complète | ADS-INF-003 |  |
| S-FunctionalLevel4 | ✅ complète | ADS-INF-003 |  |
| S-DC-2000 | ✅ complète | ADS-INF-001 |  |
| S-DC-2003 | ✅ complète | ADS-INF-001 |  |
| S-DC-2008 | ✅ complète | ADS-INF-001 |  |
| S-DC-2012 | ✅ complète | ADS-INF-001 |  |
| S-OS-W10 | ✅ complète | ADS-INF-002 |  |
| S-OS-2000 | ✅ complète | ADS-INF-002 |  |
| S-OS-Win7 | ✅ complète | ADS-INF-002 |  |
| S-OS-Win8 | ✅ complète | ADS-INF-002 |  |
| S-OS-NT | ✅ complète | ADS-INF-002 |  |
| S-OS-2003 | ✅ complète | ADS-INF-002 |  |
| S-OS-2008 | ✅ complète | ADS-INF-002 |  |
| S-OS-2012 | ✅ complète | ADS-INF-002 |  |
| S-OS-Vista | ✅ complète | ADS-INF-002 |  |
| S-OS-XP | ✅ complète | ADS-INF-002 |  |
| S-AesNotEnabled | ✅ complète | ADS-KRB-009 |  |
| S-DesEnabled | ✅ complète | ADS-KRB-008 |  |
| S-SMB-v1 | ✅ complète | ADS-AUTH-002 |  |
| S-OldNtlm | ✅ complète | ADS-AUTH-001, ADS-GPO-010 |  |
| S-DCRegistration | ❌ | — | |
| S-ADRegistration | ✅ complète | ADS-AUTH-005 |  |
| S-ADRegistrationSchema | ❌ | — | |
| S-Duplicate | ✅ complète | ADS-ACC-015 |  |
| S-Vuln-MS14-068 | ❌ | — | |
| S-Vuln-MS17_010 | ❌ | — | |
| S-DC-NotUpdated | ✅ complète | ADS-INF-008 |  |
| S-WSUS-UserProxy | ❌ | — | |
| S-WSUS-HTTP | ✅ complète | ADS-GPO-018 |  |
| S-WSUS-NoPinning | ❌ | — | |

## Comptes privilégiés (Privileged Accounts)

| Règle PingCastle | Couverture | Contrôle(s) AD Sentinel | Remarque |
|---|---|---|---|
| P-Delegated | ✅ complète | ADS-ACC-007 |  |
| P-Kerberoasting | ✅ complète | ADS-KRB-002 |  |
| P-AdminPwdTooOld | ✅ complète | ADS-PRV-010, ADS-ACC-008 |  |
| P-ProtectedUsers | ✅ complète | ADS-PRV-012 |  |
| P-LogonDenied | ✅ complète | ADS-GPO-019 |  |
| P-DisplaySpecifier | ✅ complète | ADS-GPO-022 |  |
| P-DCOwner | ✅ complète | ADS-ACL-008 |  |
| P-DangerousExtendedRight | ◐ partielle | ADS-ACL-005 | droits étendus dangereux sur les OU ; pas d'analyse exhaustive de chaque droit étendu |
| P-DsHeuristicsDoListObject | ✅ complète | ADS-LDP-005 |  |
| P-DNSAdmin | ✅ complète | ADS-PRV-007 |  |
| P-DNSDelegation | ❌ | — | |
| P-DelegationLoginScript | ✅ complète | ADS-GPO-023 |  |
| P-DelegationKeyAdmin | ✅ complète | ADS-ACL-012 |  |
| P-ExchangePrivEsc | ✅ complète | ADS-ACL-001 | WriteDacl d'un groupe Exchange sur la racine du domaine, contexte Exchange signalé |
| P-ExchangeAdminSDHolder | ◐ partielle | ADS-ACL-003 | toute ACE dangereuse sur AdminSDHolder, sans identification spécifique d'Exchange |
| P-DelegationFileDeployed | ✅ complète | ADS-GPO-023 |  |
| P-DelegationGPOData | ✅ complète | ADS-GPO-002, ADS-GPO-003, ADS-ACL-006 |  |
| P-DsHeuristicsAdminSDExMask | ✅ complète | ADS-ACL-010 |  |
| P-LoginDCEveryone | ✅ complète | ADS-GPO-012 |  |
| P-RecoveryModeUnprotected | ❌ | — | |
| P-Inactive | ✅ complète | ADS-ACC-005 |  |
| P-AdminLogin | ✅ complète | ADS-PRV-011 |  |
| P-AdminNum | ✅ complète | ADS-PRV-001 |  |
| P-OperatorsEmpty | ✅ complète | ADS-PRV-004 |  |
| P-AdminEmailOn | ✅ complète | ADS-PRV-019 |  |
| P-ControlPathIndirectEveryone | ◐ partielle | ADS-ACL-009 | contrôle déclaré, non implémenté (analyse de graphe) |
| P-ControlPathIndirectMany | ◐ partielle | ADS-ACL-009 | contrôle déclaré, non implémenté (analyse de graphe) |
| P-DelegationEveryone | ◐ partielle | ADS-ACL-001, ADS-ACL-005 | racine du domaine et OU |
| P-UnkownDelegation | ❌ | — | |
| P-DelegationDCt2a4d | ✅ complète | ADS-KRB-004, ADS-KRB-005 |  |
| P-DelegationDCa2d2 | ✅ complète | ADS-KRB-005 |  |
| P-DelegationDCsourcedeleg | ✅ complète | ADS-KRB-006 |  |
| P-UnconstrainedDelegation | ✅ complète | ADS-KRB-003 |  |
| P-SchemaAdmin | ✅ complète | ADS-PRV-002 |  |
| P-UnprotectedOU | ✅ complète | ADS-ACL-011 |  |
| P-RecycleBin | ✅ complète | ADS-INF-005 |  |
| P-ServiceDomainAdmin | ✅ complète | ADS-PRV-005 |  |
| P-TrustedCredManAccessPrivilege | ◐ partielle | ADS-GPO-011 | signalé quand accordé à un groupe large |
| P-PrivilegeEveryone | ✅ complète | ADS-GPO-011 |  |
| P-RODCRevealOnDemand | ✅ complète | ADS-PRV-013 |  |
| P-RODCAdminRevealed | ✅ complète | ADS-PRV-014 |  |
| P-RODCSYSVOLWrite | ❌ | — | |
| P-RODCNeverReveal | ✅ complète | ADS-PRV-015 |  |
| P-RODCAllowedGroup | ✅ complète | ADS-PRV-016 |  |
| P-RODCDeniedGroup | ✅ complète | ADS-PRV-017 |  |
| P-RODCKrbtgtOrphan | ✅ complète | ADS-PRV-018 |  |

## Approbations (Trusts)

| Règle PingCastle | Couverture | Contrôle(s) AD Sentinel | Remarque |
|---|---|---|---|
| T-Downlevel | ✅ complète | ADS-INF-017 |  |
| T-AlgsAES | ✅ complète | ADS-INF-019 |  |
| T-SIDFiltering | ✅ complète | ADS-INF-004 |  |
| T-SIDHistorySameDomain | ✅ complète | ADS-ACC-009 |  |
| S-Domain$$$ | ✅ complète | ADS-ACC-021 |  |
| T-SIDHistoryDangerous | ✅ complète | ADS-ACC-009 | sévérité critique si SID privilégié |
| T-SIDHistoryUnknownDomain | ◐ partielle | ADS-ACC-009 | signalé, sans distinguer les domaines disparus |
| T-FileDeployedOutOfDomain | ✅ complète | ADS-GPO-020 |  |
| T-TGTDelegation | ✅ complète | ADS-INF-018 |  |
| T-ScriptOutOfDomain | ✅ complète | ADS-GPO-020 | scripts de GPO (scripts.ini, psscripts.ini) et attribut scriptPath |
| T-Inactive | ✅ complète | ADS-INF-020 |  |
| T-AzureADSSO | ✅ complète | ADS-INF-026 |  |

## Anomalies

| Règle PingCastle | Couverture | Contrôle(s) AD Sentinel | Remarque |
|---|---|---|---|
| A-AuditPowershell | ✅ complète | ADS-GPO-007 |  |
| A-AuditDC | ◐ partielle | ADS-GPO-021 | 12 sous-catégories essentielles ; précédence entre GPO non recalculée |
| A-BackupMetadata | ✅ complète | ADS-INF-027 |  |
| A-NotEnoughDC | ✅ complète | ADS-INF-016 |  |
| A-WeakRSARootCert2 | ✅ complète | ADS-PKI-006 | racines, AIA, NTAuth et autorités d'entreprise |
| A-CertWeakRsaComponent | ✅ complète | ADS-PKI-006 | racines, AIA, NTAuth et autorités d'entreprise |
| A-WeakRSARootCert | ✅ complète | ADS-PKI-006 | racines, AIA, NTAuth et autorités d'entreprise |
| A-CertWeakDSA | ✅ complète | ADS-PKI-006 | racines, AIA, NTAuth et autorités d'entreprise |
| A-MD2IntermediateCert | ✅ complète | ADS-PKI-006 |  |
| A-MD4IntermediateCert | ✅ complète | ADS-PKI-006 |  |
| A-MD5IntermediateCert | ✅ complète | ADS-PKI-006 |  |
| A-SHA0IntermediateCert | ❌ | — | |
| A-SHA1IntermediateCert | ✅ complète | ADS-PKI-006 |  |
| A-MD2RootCert | ✅ complète | ADS-PKI-006 | racines, AIA, NTAuth et autorités d'entreprise |
| A-MD4RootCert | ✅ complète | ADS-PKI-006 | racines, AIA, NTAuth et autorités d'entreprise |
| A-MD5RootCert | ✅ complète | ADS-PKI-006 | racines, AIA, NTAuth et autorités d'entreprise |
| A-SHA0RootCert | ❌ | — | |
| A-SHA1RootCert | ✅ complète | ADS-PKI-006 | racines, AIA, NTAuth et autorités d'entreprise |
| A-CertROCA | ❌ | — | |
| A-CertTempCustomSubject | ✅ complète | ADS-PKI-001 |  |
| A-CertTempNoSecurity | ✅ complète | ADS-PKI-005 |  |
| A-CertEnrollHttp | ◐ partielle | ADS-PKI-008 | contrôle déclaré, non implémenté (sonde du serveur CA) |
| A-CertTempAnyone | ✅ complète | ADS-PKI-004 |  |
| A-CertEnrollChannelBinding | ◐ partielle | ADS-PKI-008 | contrôle déclaré, non implémenté |
| A-DCLdapsProtocol | ❌ | — | |
| A-DCLdapsProtocolAdvanced | ❌ | — | |
| A-WSUS-SslProtocol | ❌ | — | |
| A-CertTempAgent | ✅ complète | ADS-PKI-003 |  |
| A-CertTempAnyPurpose | ✅ complète | ADS-PKI-002 |  |
| A-Krbtgt | ✅ complète | ADS-KRB-007 |  |
| A-MembershipEveryone | ◐ partielle | ADS-GPO-013 | groupes restreints (GptTmpl) ; les préférences Groups.xml ne sont pas analysées |
| A-LMHashAuthorized | ✅ complète | ADS-GPO-008, ADS-AUTH-006 |  |
| A-DnsZoneAUCreateChild | ✅ complète | ADS-INF-024 |  |
| A-DnsZoneUpdate1 | ✅ complète | ADS-INF-010 |  |
| A-DnsZoneUpdate2 | ✅ complète | ADS-INF-010 |  |
| A-NoGPOLLMNR | ✅ complète | ADS-GPO-006 |  |
| A-NTFRSOnSysvol | ✅ complète | ADS-INF-006 |  |
| A-DCLdapSign | ✅ complète | ADS-LDP-001 |  |
| A-DCLdapsChannelBinding | ✅ complète | ADS-LDP-002 |  |
| A-SMB2SignatureNotEnabled | ✅ complète | ADS-AUTH-003 |  |
| A-SMB2SignatureNotRequired | ✅ complète | ADS-AUTH-003 |  |
| A-LDAPSigningDisabled | ✅ complète | ADS-GPO-015 |  |
| A-HardenedPaths | ✅ complète | ADS-GPO-017 |  |
| A-SmartCardPwdRotation | ✅ complète | ADS-ACC-020 |  |
| A-SmartCardRequired | ✅ complète | ADS-ACC-019 |  |
| A-ProtectedUsers | ✅ complète | ADS-PRV-012 |  |
| A-LAPS-Joined-Computers | ✅ complète | ADS-ACC-018 |  |
| A-LAPS-Not-Installed | ✅ complète | ADS-INF-009 |  |
| A-DCRefuseComputerPwdChange | ✅ complète | ADS-INF-021 |  |
| A-DC-Spooler | ✅ complète | ADS-AUTH-004 |  |
| A-DC-WebClient | ✅ complète | ADS-AUTH-008 |  |
| A-DC-Coerce | ❌ | — | |
| A-ReversiblePwd | ✅ complète | ADS-GPO-009 |  |
| A-UnixPwd | ✅ complète | ADS-ACC-006 |  |
| A-PwdGPO | ✅ complète | ADS-GPO-001 |  |
| A-DsHeuristicsAllowAnonNSPI | ✅ complète | ADS-LDP-004 |  |
| A-DsHeuristicsAnonymous | ✅ complète | ADS-LDP-003 |  |
| A-AnonymousAuthorizedGPO | ✅ complète | ADS-GPO-014 |  |
| A-PreWin2000Anonymous | ✅ complète | ADS-LDP-007 |  |
| A-DnsZoneTransfert | ✅ complète | ADS-INF-023 |  |
| A-NoNetSessionHardening | ❌ | — | |
| A-DsHeuristicsLDAPSecurity | ❌ | — | |
| A-DsHeuristicsDoNotVerifyUniqueness | ✅ complète | ADS-LDP-006 |  |
| A-PreWin2000AuthenticatedUsers | ✅ complète | ADS-LDP-008 |  |
| A-PreWin2000Other | ✅ complète | ADS-LDP-009 |  |
| A-RootDseAnonBinding | ❌ | — | |
| A-NullSession | ◐ partielle | ADS-AUTH-007 | configuration des DC lue dans le registre, sans test réseau anonyme |
| A-AdminSDHolder | ✅ complète | ADS-ACC-014 |  |
| A-LimitBlankPasswordUse | ✅ complète | ADS-GPO-016 |  |
| A-MinPwdLen | ✅ complète | ADS-GPO-005 |  |
| A-Guest | ✅ complète | ADS-ACC-010 |  |
| A-NoServicePolicy | ❌ | — | |

## Ajoutées dans PingCastle 4.x (notes de version 4.1.2.0)

| Règle PingCastle | Couverture | Contrôle(s) AD Sentinel | Remarque |
|---|---|---|---|
| P-DelegationKrbtgt | ✅ complète | ADS-KRB-010, ADS-KRB-006 |  |
| A-DnsHostnameMismatch | ✅ complète | ADS-ACC-017 |  |
| A-UpnSamCollision | ✅ complète | ADS-ACC-016 |  |
| (détection de faux changements de mot de passe, 2 règles) | ❌ | — | règle récente, identifiant non publié sur la page des règles |
| (collision Unicode de SPN « KerberLoss ») | ❌ | — | règle récente, identifiant non publié sur la page des règles |
