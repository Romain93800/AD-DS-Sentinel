# Catalogue des contrôles

Généré par `scripts/gen_docs.py` depuis le registre (`app.engine.registry`). Chaque contrôle est une classe Python pure : snapshot → résultat. Un contrôle dont les données requises n'ont pas été collectées renvoie « non évalué », jamais « vulnérable » ni « conforme ».

Statut : ✅ implémenté et couvert par les tests (labo vulnérable + labo durci) · ⛔ déclaré, non implémenté.


## Sécurité des comptes

| ID | Contrôle | Sévérité | Données requises | Statut |
|---|---|---|---|---|
| ADS-ACC-001 | Comptes utilisateurs actifs inutilisés | medium | users | ✅ |
| ADS-ACC-002 | Comptes privilégiés avec mot de passe sans expiration | high | users, privileged_groups | ✅ |
| ADS-ACC-003 | Comptes autorisés à ne pas avoir de mot de passe | high | users | ✅ |
| ADS-ACC-004 | Comptes stockant le mot de passe en chiffrement réversible | high | users | ✅ |
| ADS-ACC-005 | Comptes administrateurs inutilisés | high | users, privileged_groups | ✅ |
| ADS-ACC-006 | Mots de passe exposés dans des attributs lisibles | high | users | ✅ |
| ADS-ACC-007 | Comptes privilégiés délégables | medium | users, privileged_groups | ✅ |
| ADS-ACC-008 | Mot de passe ancien sur le compte Administrator intégré | medium | users | ✅ |
| ADS-ACC-009 | Comptes avec historique de SID (sIDHistory) | medium | users | ✅ |
| ADS-ACC-010 | Compte Invité (Guest) activé | medium | users | ✅ |
| ADS-ACC-011 | Comptes avec mot de passe sans expiration | low | users, privileged_groups | ✅ |
| ADS-ACC-012 | Groupe principal modifié (appartenance masquée) | medium | users, computers | ✅ |
| ADS-ACC-013 | Comptes ordinateurs avec chiffrement réversible du mot de passe | medium | computers | ✅ |
| ADS-ACC-014 | Anciens comptes privilégiés encore marqués adminCount=1 | low | users, privileged_groups | ✅ |
| ADS-ACC-015 | Objets dupliqués par conflit de réplication (CNF) | low | users, computers | ✅ |
| ADS-ACC-016 | UPN en collision avec le nom d'un autre compte | medium | users, computers | ✅ |
| ADS-ACC-017 | Ordinateurs dont le dNSHostName ne correspond pas au nom | medium | computers, domain_controllers | ✅ |
| ADS-ACC-018 | Mot de passe LAPS lisible par l'utilisateur qui a joint l'ordinateur | medium | computers | ✅ |
| ADS-ACC-019 | Comptes à carte à puce obligatoire dont le hash n'est jamais renouvelé | medium | users | ✅ |
| ADS-ACC-020 | Rotation automatique des secrets des comptes à carte à puce désactivée | low | users, domain | ✅ |
| ADS-ACC-021 | Groupe d'audit de migration sIDHistory (« $$$ ») encore présent | low | domain | ✅ |

## Kerberos

| ID | Contrôle | Sévérité | Données requises | Statut |
|---|---|---|---|---|
| ADS-KRB-001 | Comptes vulnérables à l'AS-REP Roasting | high | users, privileged_groups | ✅ |
| ADS-KRB-002 | Comptes utilisateurs exposés au Kerberoasting | medium | users, privileged_groups | ✅ |
| ADS-KRB-003 | Délégation Kerberos non contrainte | critical | users, computers, domain_controllers | ✅ |
| ADS-KRB-004 | Délégation contrainte avec transition de protocole | high | users, computers, domain_controllers | ✅ |
| ADS-KRB-005 | Délégation contrainte vers des services de contrôleurs de domaine | critical | users, computers, domain_controllers | ✅ |
| ADS-KRB-006 | Délégation basée sur les ressources (RBCD) sur un objet sensible | critical | users, computers, domain_controllers | ✅ |
| ADS-KRB-007 | Mot de passe krbtgt ancien | medium | users | ✅ |
| ADS-KRB-008 | Chiffrement Kerberos DES autorisé | high | users, computers | ✅ |
| ADS-KRB-009 | Comptes de service limités à RC4 | medium | users | ✅ |
| ADS-KRB-010 | Délégation contrainte vers le service krbtgt | critical | users, computers, service_accounts | ✅ |

## LDAP et authentification

| ID | Contrôle | Sévérité | Données requises | Statut |
|---|---|---|---|---|
| ADS-AUTH-001 | NTLMv1 / LM acceptés par les contrôleurs de domaine | high | domain_controllers | ✅ |
| ADS-AUTH-002 | SMBv1 activé sur des contrôleurs de domaine | high | domain_controllers | ✅ |
| ADS-AUTH-003 | Signature SMB non exigée sur des contrôleurs de domaine | high | domain_controllers | ✅ |
| ADS-AUTH-004 | Service Spouleur d'impression actif sur des contrôleurs de domaine | high | domain_controllers | ✅ |
| ADS-AUTH-005 | Les utilisateurs peuvent joindre des ordinateurs au domaine | medium | domain | ✅ |
| ADS-AUTH-006 | Stockage des hashs LM autorisé sur des contrôleurs de domaine | medium | domain_controllers | ✅ |
| ADS-AUTH-007 | Sessions anonymes (null sessions) autorisées sur des contrôleurs de domaine | high | domain_controllers | ✅ |
| ADS-AUTH-008 | Service WebClient présent et actif sur des contrôleurs de domaine | medium | domain_controllers | ✅ |
| ADS-LDP-001 | Signature LDAP non exigée | high | domain_controllers | ✅ |
| ADS-LDP-002 | Liaison de canal LDAP (channel binding) non appliquée | medium | domain_controllers | ✅ |
| ADS-LDP-003 | Accès LDAP anonyme autorisé (dSHeuristics) | high | domain | ✅ |
| ADS-LDP-004 | Accès NSPI anonyme autorisé (dSHeuristics) | medium | domain | ✅ |
| ADS-LDP-005 | Mode de visibilité « List Object » activé (dSHeuristics) | low | domain | ✅ |
| ADS-LDP-006 | Contrôle d'unicité des UPN/SPN désactivé (dSHeuristics) | medium | domain | ✅ |
| ADS-LDP-007 | Accès anonyme via le groupe « pré-Windows 2000 » | high | privileged_groups | ✅ |
| ADS-LDP-008 | « Utilisateurs authentifiés » membre du groupe « pré-Windows 2000 » | low | privileged_groups | ✅ |
| ADS-LDP-009 | Membres non standard dans le groupe « pré-Windows 2000 » | low | privileged_groups | ✅ |

## Stratégies de groupe

| ID | Contrôle | Sévérité | Données requises | Statut |
|---|---|---|---|---|
| ADS-GPO-001 | Mots de passe dans les préférences de stratégie de groupe (cpassword) | critical | gpp | ✅ |
| ADS-GPO-002 | GPO modifiables par tous les utilisateurs | critical | gpos | ✅ |
| ADS-GPO-003 | GPO critiques modifiables par des comptes non privilégiés | high | gpos, privileged_groups | ✅ |
| ADS-GPO-004 | GPO non appliquées | low | gpos | ✅ |
| ADS-GPO-005 | Politique de mot de passe du domaine faible | high | password_policy | ✅ |
| ADS-GPO-006 | LLMNR n'est pas désactivé par GPO | medium | gpos, gpo_settings | ✅ |
| ADS-GPO-007 | Journalisation des blocs de script PowerShell non activée par GPO | medium | gpos, gpo_settings | ✅ |
| ADS-GPO-008 | GPO autorisant le stockage des hashs LM | high | gpos, gpo_settings | ✅ |
| ADS-GPO-009 | GPO activant le chiffrement réversible des mots de passe | high | gpos, gpo_settings | ✅ |
| ADS-GPO-010 | GPO autorisant l'authentification LM / NTLMv1 | high | gpos, gpo_settings | ✅ |
| ADS-GPO-011 | Privilèges sensibles accordés à des groupes larges par GPO | high | gpos, gpo_settings | ✅ |
| ADS-GPO-012 | Ouverture de session sur les contrôleurs de domaine accordée à des groupes larges | high | gpos, gpo_settings | ✅ |
| ADS-GPO-013 | Groupes locaux sensibles alimentés par des groupes larges (GPO) | high | gpos, gpo_settings | ✅ |
| ADS-GPO-014 | GPO ouvrant l'accès anonyme | medium | gpos, gpo_settings | ✅ |
| ADS-GPO-015 | GPO désactivant la signature LDAP côté client | medium | gpos, gpo_settings | ✅ |
| ADS-GPO-016 | GPO autorisant l'usage réseau des comptes locaux sans mot de passe | medium | gpos, gpo_settings | ✅ |
| ADS-GPO-017 | Chemins UNC durcis (SYSVOL / NETLOGON) affaiblis par GPO | medium | gpos, gpo_settings | ✅ |
| ADS-GPO-018 | WSUS configuré en HTTP | medium | gpos, gpo_settings | ✅ |
| ADS-GPO-019 | Aucune GPO n'interdit aux administrateurs du domaine l'ouverture de session sur les postes et serveurs | medium | gpos, gpo_settings | ✅ |
| ADS-GPO-020 | Scripts et fichiers déployés par GPO hébergés hors du domaine | medium | gpos, gpo_settings, computers | ✅ |
| ADS-GPO-021 | Stratégie d'audit des contrôleurs de domaine incomplète | medium | gpos, gpo_settings | ✅ |
| ADS-GPO-022 | Menus contextuels de l'annuaire lançant un programme externe | medium | domain | ✅ |
| ADS-GPO-023 | Scripts ou fichiers déployés modifiables par des comptes non privilégiés | high | file_acls | ✅ |

## Permissions Active Directory

| ID | Contrôle | Sévérité | Données requises | Statut |
|---|---|---|---|---|
| ADS-ACL-001 | Permissions dangereuses sur la racine du domaine | critical | acls, privileged_groups | ✅ |
| ADS-ACL-002 | Droits de réplication (DCSync) accordés à des comptes non privilégiés | critical | acls, privileged_groups | ✅ |
| ADS-ACL-003 | Permissions dangereuses sur AdminSDHolder | critical | acls, privileged_groups | ✅ |
| ADS-ACL-004 | Permissions dangereuses sur les groupes privilégiés | critical | acls, privileged_groups | ✅ |
| ADS-ACL-005 | Permissions dangereuses sur des unités d'organisation | high | acls, privileged_groups | ✅ |
| ADS-ACL-006 | Permissions dangereuses sur les objets GPO (annuaire) | high | acls, privileged_groups | ✅ |
| ADS-ACL-007 | Permissions dangereuses sur des comptes privilégiés ou des contrôleurs de domaine | critical | acls, privileged_groups | ✅ |
| ADS-ACL-008 | Objets sensibles appartenant à un principal non privilégié | high | acls, privileged_groups | ✅ |
| ADS-ACL-009 | Chemins d'escalade de privilèges indirects (multi-sauts) | high | — | ⛔ Non implémenté |
| ADS-ACL-010 | Groupes d'opérateurs exclus de la protection AdminSDHolder (dSHeuristics) | medium | domain | ✅ |
| ADS-ACL-011 | Unités d'organisation non protégées contre la suppression accidentelle | low | acls, ous | ✅ |
| ADS-ACL-012 | Key Admins / Enterprise Key Admins en contrôle total sur la racine du domaine | high | acls | ✅ |

## Infrastructure

| ID | Contrôle | Sévérité | Données requises | Statut |
|---|---|---|---|---|
| ADS-INF-001 | Contrôleurs de domaine sous un système obsolète | high | domain_controllers | ✅ |
| ADS-INF-002 | Ordinateurs actifs sous un système non supporté | high | computers | ✅ |
| ADS-INF-003 | Niveaux fonctionnels du domaine ou de la forêt anciens | medium | domain | ✅ |
| ADS-INF-004 | Relations d'approbation sans filtrage de SID | high | trusts | ✅ |
| ADS-INF-005 | Corbeille Active Directory désactivée | low | domain | ✅ |
| ADS-INF-006 | SYSVOL répliqué par FRS | high | domain | ✅ |
| ADS-INF-007 | Échecs de réplication entre contrôleurs de domaine | medium | replication | ✅ |
| ADS-INF-008 | Contrôleurs de domaine non mis à jour | high | domain_controllers | ✅ |
| ADS-INF-009 | Ordinateurs sans gestion LAPS du mot de passe administrateur local | high | computers | ✅ |
| ADS-INF-010 | Zones DNS acceptant les mises à jour dynamiques non sécurisées | high | dns | ✅ |
| ADS-INF-011 | Sous-réseaux AD non associés à un site | low | sites | ✅ |
| ADS-INF-012 | Comptes ordinateurs actifs inutilisés | low | computers | ✅ |
| ADS-INF-013 | Ordinateurs actifs ne renouvelant plus leur mot de passe machine | low | computers | ✅ |
| ADS-INF-014 | Contrôleurs de domaine ne renouvelant plus leur mot de passe machine | medium | computers | ✅ |
| ADS-INF-015 | Objets de contrôleurs de domaine inactifs | medium | computers | ✅ |
| ADS-INF-016 | Un seul contrôleur de domaine inscriptible | medium | domain_controllers | ✅ |
| ADS-INF-017 | Approbations de niveau inférieur (Windows NT) | medium | trusts | ✅ |
| ADS-INF-018 | Approbation autorisant la délégation de TGT | high | trusts | ✅ |
| ADS-INF-019 | Approbations n'utilisant pas AES | medium | trusts | ✅ |
| ADS-INF-020 | Approbations probablement inactives | low | trusts | ✅ |
| ADS-INF-021 | Contrôleurs de domaine refusant les changements de mot de passe machine | medium | domain_controllers | ✅ |
| ADS-INF-022 | Extension de schéma Java (RFC 2713) présente | low | domain | ✅ |
| ADS-INF-023 | Transferts de zone DNS autorisés vers n'importe quel serveur | medium | dns | ✅ |
| ADS-INF-024 | Tout utilisateur peut créer des enregistrements DNS (zones intégrées à AD) | medium | dns_acls | ✅ |
| ADS-INF-025 | Comptes de cluster dont le mot de passe n'est plus renouvelé | low | computers | ✅ |
| ADS-INF-026 | Clé Kerberos du compte d'authentification unique Microsoft Entra non renouvelée | medium | computers | ✅ |
| ADS-INF-027 | Sauvegarde de l'annuaire absente ou trop ancienne | high | domain | ✅ |

## Comptes et groupes privilégiés

| ID | Contrôle | Sévérité | Données requises | Statut |
|---|---|---|---|---|
| ADS-PRV-001 | Nombre excessif de membres dans Domain Admins | medium | privileged_groups | ✅ |
| ADS-PRV-002 | Schema Admins n'est pas vide | medium | privileged_groups | ✅ |
| ADS-PRV-003 | Enterprise Admins contient des membres permanents | medium | privileged_groups | ✅ |
| ADS-PRV-004 | Membres dans les groupes d'opérateurs intégrés | high | privileged_groups | ✅ |
| ADS-PRV-005 | Comptes de service privilégiés | critical | privileged_groups, users | ✅ |
| ADS-PRV-006 | Comptes ordinateurs membres de groupes privilégiés | high | privileged_groups | ✅ |
| ADS-PRV-007 | Membres du groupe DnsAdmins | medium | privileged_groups | ✅ |
| ADS-PRV-008 | Comptes désactivés encore membres de groupes privilégiés | low | privileged_groups | ✅ |
| ADS-PRV-009 | Groupes imbriqués dans des groupes privilégiés | medium | privileged_groups | ✅ |
| ADS-PRV-010 | Comptes privilégiés avec mot de passe ancien | medium | privileged_groups, users | ✅ |
| ADS-PRV-011 | Compte Administrator intégré utilisé récemment | medium | users | ✅ |
| ADS-PRV-012 | Comptes privilégiés hors du groupe Protected Users | medium | users, privileged_groups | ✅ |
| ADS-PRV-013 | Comptes privilégiés autorisés à être mis en cache sur un RODC | high | domain_controllers, privileged_groups | ✅ |
| ADS-PRV-014 | Secrets de comptes privilégiés mis en cache sur un RODC | critical | domain_controllers, privileged_groups | ✅ |
| ADS-PRV-015 | Protection « jamais réplicables » incomplète sur un RODC | high | domain_controllers, privileged_groups | ✅ |
| ADS-PRV-016 | Groupe « Allowed RODC Password Replication Group » non vide | low | domain_controllers, privileged_groups | ✅ |
| ADS-PRV-017 | Groupe « Denied RODC Password Replication Group » incomplet | medium | domain_controllers, privileged_groups | ✅ |
| ADS-PRV-018 | Comptes krbtgt de RODC orphelins | low | users, domain_controllers | ✅ |
| ADS-PRV-019 | Comptes privilégiés disposant d'une adresse de messagerie | low | users, privileged_groups | ✅ |

## Services de certificats (ADCS)

| ID | Contrôle | Sévérité | Données requises | Statut |
|---|---|---|---|---|
| ADS-PKI-001 | Modèle de certificat permettant d'usurper n'importe quel compte (ESC1) | critical | adcs | ✅ |
| ADS-PKI-002 | Modèle de certificat « tout usage » ouvert aux utilisateurs (ESC2) | high | adcs | ✅ |
| ADS-PKI-003 | Modèle « agent d'inscription » ouvert aux utilisateurs (ESC3) | high | adcs | ✅ |
| ADS-PKI-004 | Modèle de certificat modifiable par des comptes non privilégiés (ESC4) | high | adcs | ✅ |
| ADS-PKI-005 | Modèle d'authentification sans extension de sécurité (ESC9) | medium | adcs | ✅ |
| ADS-PKI-006 | Certificats d'autorité utilisant une cryptographie faible | medium | adcs | ✅ |
| ADS-PKI-007 | Autorité acceptant des noms alternatifs arbitraires (EDITF_ATTRIBUTESUBJECTALTNAME2, ESC6) | critical | adcs | ⛔ Non implémenté |
| ADS-PKI-008 | Inscription web ADCS en HTTP / NTLM relayable (ESC8) | high | adcs | ⛔ Non implémenté |

**Total : 137 contrôles, 134 implémentés.**
