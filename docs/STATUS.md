# État du projet — itération 1 (12/12/2026)

## Réalisé

| Phase | Contenu | État |
|---|---|---|
| 1. Architecture | `docs/ARCHITECTURE.md`, `SECURITY.md`, `SNAPSHOT_SCHEMA.md`, `CHECKS.md` | ✔ |
| 2. Collecte AD | Collecteur PowerShell modulaire, lecture seule (`collector/`) : domaine, politiques, DC (+ registre/SMB/Spooler/correctifs/événement 2887 via WinRM), utilisateurs, ordinateurs, comptes de service, groupes privilégiés (imbrication résolue), approbations, OU, GPO (+ permissions, GPP), ACL, sites, réplication, DNS | ✔ écrit, syntaxe validée par PowerShell 7.7, **non exécuté sur un AD réel** |
| 3. Analyse | 63 contrôles (catégories A à G), 62 implémentés, 1 « Non implémenté » (ADS-ACL-009) ; score, niveau de risque, scores par catégorie, couverture | ✔ testé |
| 4. Interface | 10 modules + connexion/initialisation, détail de vulnérabilité, détail de plan | ✔ testé dans le navigateur |
| 5. Remédiation | Plans, scripts contextualisés, explication par commande, prérequis, objets modifiés, rollback, vérification, 3 modes, quatre yeux, confirmation, détection de modification partielle, export `.ps1` | ✔ logique testée, **exécution réelle non testée** |
| 6. Rapports | Exécutif / technique HTML (impression PDF), CSV, JSON, masquage, comparaison d'audits | ✔ testé (PDF natif : à faire) |
| 7. Sécurité | RBAC, argon2id, JWT, verrouillage, journal d'audit chaîné, anti-injection PowerShell, aucun secret AD stocké | ✔ testé |

## Ce qui fonctionne réellement (vérifié)

* **Analyse d'un snapshot** : import → validation de schéma → 63 contrôles → constats avec objets, preuves et recommandations → score. Vérifié sur deux laboratoires synthétiques (`backend/tests/builders.py`) : un domaine durci (score 100, 0 échec, 0 non évalué) et un domaine vulnérable (chaque contrôle implémenté détecte ses objets).
* **Données manquantes** : module absent ou DC injoignable → « non évalué », jamais un faux positif ni un faux « conforme ».
* **Génération de remédiation** : chaque script généré n'utilise que des cmdlets réelles (liste blanche testée), est épinglé sur le PDC et produit un résultat structuré `ADS-RESULT:`.
* **Syntaxe PowerShell** : le collecteur (8 fichiers), les 207 scripts générés par les 62 contrôles (remédiation, rollback, vérification) et l'export de plan sont analysés par le parseur PowerShell, sans exécution : aucune erreur, aucune syntaxe réservée à PowerShell 7, aucun paramètre absent de Windows PowerShell 5.1.
* **Garde-fous** : exécution refusée hors mode `controlled`, sans approbation, avec mauvaise confirmation, ou par le demandeur lui-même (quatre yeux) ; sans moteur PowerShell, l'exécution échoue proprement.
* **API + interface** : parcours complet testé dans le navigateur (connexion, tableau de bord, découverte, vulnérabilité, création de plan, refus 4 yeux, comparaison, paramètres).

## Ce qui n'est PAS encore vérifié

* **Aucun test contre un Active Directory réel** : le poste de développement est un Mac sans domaine. Le collecteur et les scripts générés ont été analysés syntaxiquement mais jamais exécutés. Ce que l'analyse syntaxique ne voit pas : noms de paramètres des cmdlets AD/GroupPolicy (modules absents sur macOS), comportement réel face à l'annuaire.
* L'exécution réelle des remédiations, des vérifications et des rollbacks.
* La montée en charge (domaines de plus de 100 000 objets).

## Tests

| Suite | Contenu | Résultat |
|---|---|---|
| `backend/tests/test_checks.py` | 73 tests : chaque contrôle (vulnérable / durci), escalade de sévérité, données manquantes, DC injoignable, valeurs par défaut du registre, Entra Connect, reproductibilité | ✔ |
| `backend/tests/test_security.py` | 16 tests : littéraux PowerShell / injection, conformité de toutes les remédiations générées, collecteur sans verbe d'écriture, absence de fonctionnalités PowerShell 6+ | ✔ |
| `backend/tests/test_powershell_syntax.py` | 3 tests : analyse syntaxique du collecteur, de tous les scripts générés et de l'export de plan ; contrôle que le vérificateur détecte bien erreurs et syntaxe PS 7 (ignorés si PowerShell est absent) | ✔ |
| `backend/tests/test_api.py` | 17 tests de bout en bout : authentification, RBAC, tableau de bord vide sans fausses données, import, constats, comparaison, workflow de remédiation, export, rapports, paramètres, intégrité du journal, verrouillage | ✔ |
| Frontend | `npm run typecheck` + `npm run build` + parcours manuel dans le navigateur | ✔ |

Total backend : **109 tests réussis**.

## Prochaines étapes

1. **Validation sur un domaine de laboratoire Windows** (Windows Server 2019/2022/2025 + RSAT) : exécuter le collecteur, comparer avec PingCastle / Purple Knight, corriger les écarts ; exécuter chaque type de remédiation et son rollback.
2. Vérifier les noms de paramètres des cmdlets AD/GroupPolicy (PSScriptAnalyzer avec les modules RSAT, sur Windows).
3. Génération PDF native (WeasyPrint ou équivalent).
4. ADS-ACL-009 et contrôles supplémentaires (ADCS / ESC1-ESC8, exposition Kerberos pré-auth étendue, chemins d'attaque par graphe).
5. Déploiement Windows : service (NSSM / service natif), gMSA, HTTPS, PostgreSQL, paquet d'installation.
6. Moteur de recommandation LLM optionnel (lecture seule, données pseudonymisées, sans accès à la remédiation).
7. Planification des audits et notifications de régression.
