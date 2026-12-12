# État du projet — itération 2 (12/12/2026)

## Réalisé

| Phase | Contenu | État |
|---|---|---|
| 1. Architecture | `docs/ARCHITECTURE.md`, `SECURITY.md`, `SNAPSHOT_SCHEMA.md`, `CHECKS.md`, `PINGCASTLE_COVERAGE.md` | ✔ |
| 2. Collecte AD | Collecteur PowerShell modulaire en lecture seule (`collector/`, 9 fichiers). Domaine, politiques, DC (registre, SMB, services Spooler/WebClient, correctifs et événement 2887 via WinRM), utilisateurs, ordinateurs, comptes de service, groupes privilégiés (imbrication résolue, plus Pre-Windows 2000 et Replicator), approbations (y compris types de chiffrement et dernière modification), OU, GPO (permissions, contenu `GptTmpl.inf` / `Registry.pol`, mots de passe GPP), ACL, ADCS (autorités, modèles et leurs DACL), sites, réplication, DNS | ✔ écrit, syntaxe validée par PowerShell 7.7, **non exécuté sur un AD réel** |
| 3. Analyse | **109 contrôles en 8 catégories, dont 106 implémentés** et 3 « Non implémenté » (ADS-ACL-009 chemins d'attaque, ADS-PKI-007 ESC6, ADS-PKI-008 ESC8). Score, niveau de risque, scores par catégorie, couverture | ✔ testé |
| 4. Interface | 10 modules, connexion/initialisation, détail de vulnérabilité, détail de plan | ✔ testé dans le navigateur |
| 5. Remédiation | Plans, scripts contextualisés, explication par commande, prérequis, objets modifiés, rollback, vérification, 3 modes, quatre yeux, confirmation, détection de modification partielle, export `.ps1` | ✔ logique testée, **exécution réelle non testée** |
| 6. Rapports | Exécutif / technique HTML (impression PDF), CSV, JSON, masquage, comparaison d'audits | ✔ testé (PDF natif : à faire) |
| 7. Sécurité | RBAC, argon2id, JWT, verrouillage, journal d'audit chaîné, anti-injection PowerShell, aucun secret AD stocké | ✔ testé |

### Itération 2 : rattrapage de PingCastle

Référence : liste publique des règles PingCastle (186 règles, plus 5 annoncées en version 4.1.2.0). Le détail règle par règle est dans [PINGCASTLE_COVERAGE.md](PINGCASTLE_COVERAGE.md).

**Couverture : 109 règles complètement, 19 partiellement, 63 non couvertes, sur 191.** Elle était d'environ 55 règles avant cette itération.

46 contrôles ont été ajoutés en trois lots :

* **Lot 1, données d'annuaire et durcissement des DC (25 contrôles) :**
  * comptes : mots de passe sans expiration, groupe principal modifié (appartenance masquée), comptes ordinateurs à chiffrement réversible, `adminCount` orphelins, doublons CNF ;
  * comptes privilégiés : compte Administrator intégré utilisé, comptes privilégiés hors Protected Users ;
  * dSHeuristics : NSPI anonyme, List Object, unicité UPN/SPN, exclusion de groupes d'opérateurs d'AdminSDHolder ;
  * groupe « pré-Windows 2000 » (Anonymous, Authenticated Users) ;
  * contrôleurs de domaine : sessions anonymes, service WebClient, refus du changement de mot de passe machine ;
  * objets obsolètes : ordinateurs inactifs, mots de passe machine figés (ordinateurs et DC), objets DC inactifs, DC unique ;
  * approbations : NT4, délégation de TGT (0x800), sans AES, inactives.
* **Lot 2, contenu des GPO (13 contrôles)** : LLMNR, journalisation PowerShell, hash LM, chiffrement réversible, LM/NTLMv1, privilèges dangereux accordés à des groupes larges, ouverture de session sur les DC, groupes locaux sensibles, accès anonyme, signature LDAP client, mots de passe vides, chemins UNC durcis, WSUS en HTTP.
* **Lot 3, ADCS (8 contrôles)** : ESC1, ESC2, ESC3, ESC4, ESC9 (extension de sécurité absente), cryptographie faible des certificats d'autorité. ESC6 et ESC8 sont déclarés « Non implémenté », car ils nécessitent un accès au serveur de l'autorité.

Changement de comportement : ADS-ACC-005 (administrateurs inutilisés) exclut désormais le compte Administrator intégré (RID 500). Ce compte doit justement rester inutilisé, comme compte de secours, et son usage est contrôlé par ADS-PRV-011.

## Ce qui fonctionne réellement (vérifié)

* **Analyse d'un snapshot** : import, validation de schéma, puis 109 contrôles. Chaque constat porte ses objets, ses preuves et ses recommandations, puis le score est calculé. C'est vérifié sur deux laboratoires synthétiques (`backend/tests/builders.py`) :
  * un domaine durci, qui obtient 100 sans aucun échec ni contrôle « non évalué » ;
  * un domaine vulnérable, où chaque contrôle implémenté détecte les objets attendus.
* **Lecture des GPO** : les fichiers `Registry.pol` sont lus selon le format PReg (MS-GPREG) et `GptTmpl.inf` est lu en UTF-16 et UTF-8. Un fichier corrompu est signalé (« GPO illisible ») et n'est jamais compté comme conforme.
* **Données manquantes** : un module absent, un DC injoignable ou un snapshot produit par un collecteur antérieur donnent « non évalué », jamais un faux positif ni un faux « conforme ».
* **Génération de remédiation** : 311 scripts générés sur le labo vulnérable, dont 90 actions exécutables. Ils n'utilisent que des cmdlets réelles (liste blanche testée), visent l'émulateur PDC et produisent un résultat structuré `ADS-RESULT:`. Les modifications de dSHeuristics et des modèles de certificats relisent la valeur avant d'écrire, et s'arrêtent si elle a changé depuis l'audit.
* **Syntaxe PowerShell** : le collecteur, tous les scripts générés et l'export de plan passent l'analyse syntaxique, sans exécution. Aucune erreur, aucune syntaxe réservée à PowerShell 7, aucun paramètre absent de Windows PowerShell 5.1.
* **Garde-fous** : l'exécution est refusée hors mode `controlled`, sans approbation, avec une mauvaise confirmation, ou quand l'approbateur est le demandeur (quatre yeux). Sans moteur PowerShell, l'exécution échoue proprement. Le générateur de scripts refuse toute valeur non conforme à son format, ce qu'un test a déclenché pendant le développement.

## Ce qui n'est PAS encore vérifié

* **Aucun test contre un Active Directory réel.** Le poste de développement est un Mac sans domaine. Le collecteur et les scripts générés ont été analysés syntaxiquement, mais jamais exécutés. L'analyse syntaxique ne voit pas :
  * les noms de paramètres des cmdlets AD et GroupPolicy (modules absents sur macOS) ;
  * le comportement réel face à l'annuaire ;
  * le format réel des fichiers `GptTmpl.inf` et `Registry.pol` produits par Windows. Les fixtures de test sont construites d'après la spécification publiée.
* L'exécution réelle des remédiations, des vérifications et des rollbacks.
* La montée en charge (domaines de plus de 100 000 objets).

## Tests

| Suite | Contenu | Résultat |
|---|---|---|
| `backend/tests/test_checks.py` | 119 tests : chaque contrôle (labo vulnérable et labo durci), escalade de sévérité, données manquantes, DC injoignable, valeurs par défaut du registre, Entra Connect, reproductibilité, cas limites ADCS | ✔ |
| `backend/tests/test_gpo_parse.py` | 8 tests : `Registry.pol` (types, directives de suppression, fichiers malformés), `GptTmpl.inf` (UTF-16 avec BOM, UTF-8), GPO illisible signalée | ✔ |
| `backend/tests/test_security.py` | 16 tests : littéraux PowerShell et injection, conformité de toutes les remédiations générées, collecteur sans verbe d'écriture, absence de fonctionnalités PowerShell 6+ | ✔ |
| `backend/tests/test_powershell_syntax.py` | 3 tests : analyse syntaxique du collecteur, de tous les scripts générés et de l'export de plan ; vérification que le contrôle détecte bien les erreurs | ✔ |
| `backend/tests/test_api.py` | 17 tests de bout en bout : authentification, RBAC, import, constats, comparaison, workflow de remédiation, rapports, paramètres, journal d'audit | ✔ |
| Frontend | `npm run typecheck`, `npm run build` | ✔ |

Total backend : **163 tests réussis**.

## Prochaines étapes

1. **Valider sur un domaine de laboratoire Windows** (Windows Server 2019, 2022 et 2025, RSAT, ADCS). Exécuter le collecteur, comparer avec PingCastle, corriger les écarts, puis exécuter chaque type de remédiation et son rollback.
2. **Combler la suite des écarts PingCastle** ([PINGCASTLE_COVERAGE.md](PINGCASTLE_COVERAGE.md)) :
   * RODC (7 règles) ;
   * contenu des GPO restant : préférences Groups.xml, audit des DC, ASR, options des dossiers, scripts hors domaine ;
   * ADCS côté serveur : ESC6, ESC8, LDAPS/TLS ;
   * DNS : création d'enregistrements par les utilisateurs authentifiés, transferts de zone ;
   * Exchange ;
   * sauvegarde AD (métadonnées) ;
   * MS14-068 et MS17-010.
3. **Module de chemins d'attaque** (graphe : appartenances, ACE, délégations, sessions), qui permettra d'implémenter ADS-ACL-009.
4. **Génération PDF native**.
5. **Déploiement Windows** : service, gMSA, HTTPS, PostgreSQL.
6. **Moteur de recommandation LLM optionnel** : lecture seule, données pseudonymisées.
