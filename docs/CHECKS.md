# Catalogue des contrôles

Généré depuis le code (`app.engine.registry`). Chaque contrôle est une classe Python pure : snapshot → résultat.
Un contrôle dont les données requises n'ont pas été collectées renvoie « non évalué », jamais « vulnérable » ni « conforme ».

Statut : ✅ implémenté et couvert par les tests (`backend/tests/test_checks.py`, cas vulnérable + cas durci) · ⛔ déclaré, non implémenté.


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

## LDAP et authentification

| ID | Contrôle | Sévérité | Données requises | Statut |
|---|---|---|---|---|
| ADS-AUTH-001 | NTLMv1 / LM acceptés par les contrôleurs de domaine | high | domain_controllers | ✅ |
| ADS-AUTH-002 | SMBv1 activé sur des contrôleurs de domaine | high | domain_controllers | ✅ |
| ADS-AUTH-003 | Signature SMB non exigée sur des contrôleurs de domaine | high | domain_controllers | ✅ |
| ADS-AUTH-004 | Service Spouleur d'impression actif sur des contrôleurs de domaine | high | domain_controllers | ✅ |
| ADS-AUTH-005 | Les utilisateurs peuvent joindre des ordinateurs au domaine | medium | domain | ✅ |
| ADS-AUTH-006 | Stockage des hashs LM autorisé sur des contrôleurs de domaine | medium | domain_controllers | ✅ |
| ADS-LDP-001 | Signature LDAP non exigée | high | domain_controllers | ✅ |
| ADS-LDP-002 | Liaison de canal LDAP (channel binding) non appliquée | medium | domain_controllers | ✅ |
| ADS-LDP-003 | Accès LDAP anonyme autorisé (dSHeuristics) | high | domain | ✅ |

## Stratégies de groupe

| ID | Contrôle | Sévérité | Données requises | Statut |
|---|---|---|---|---|
| ADS-GPO-001 | Mots de passe dans les préférences de stratégie de groupe (cpassword) | critical | gpp | ✅ |
| ADS-GPO-002 | GPO modifiables par tous les utilisateurs | critical | gpos | ✅ |
| ADS-GPO-003 | GPO critiques modifiables par des comptes non privilégiés | high | gpos, privileged_groups | ✅ |
| ADS-GPO-004 | GPO non appliquées | low | gpos | ✅ |
| ADS-GPO-005 | Politique de mot de passe du domaine faible | high | password_policy | ✅ |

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

**Total : 63 contrôles, 62 implémentés.**
