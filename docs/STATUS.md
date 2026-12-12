# État du projet — itération 4 (12/12/2026)

## Réalisé

| Phase | Contenu | État |
|---|---|---|
| 1. Architecture | `docs/ARCHITECTURE.md`, `SECURITY.md`, `SNAPSHOT_SCHEMA.md`, `CHECKS.md`, `PINGCASTLE_COVERAGE.md` | ✔ |
| 2. Collecte AD | Collecteur PowerShell modulaire en lecture seule (`collector/`, 9 fichiers). Depuis l'itération 3, il relève aussi : stratégie de réplication des RODC, UPN, messagerie et scriptPath des comptes, créateur et propriétaire des ordinateurs joints par un utilisateur, DACL des zones DNS, transferts de zone, scripts de GPO, certificats racine / AIA / NTAuth. Domaine, politiques, DC (registre, SMB, services Spooler/WebClient, correctifs et événement 2887 via WinRM), utilisateurs, ordinateurs, comptes de service, groupes privilégiés (imbrication résolue, plus Pre-Windows 2000 et Replicator), approbations (y compris types de chiffrement et dernière modification), OU, GPO (permissions, contenu `GptTmpl.inf` / `Registry.pol`, mots de passe GPP), ACL, ADCS (autorités, modèles et leurs DACL), sites, réplication, DNS | ✔ écrit, syntaxe validée par PowerShell 7.7, **non exécuté sur un AD réel** |
| 3. Analyse | **137 contrôles en 8 catégories, dont 134 implémentés** et 3 « Non implémenté » (ADS-ACL-009 chemins d'attaque, ADS-PKI-007 ESC6, ADS-PKI-008 ESC8). Score, niveau de risque, scores par catégorie, couverture | ✔ testé |
| 4. Interface | 10 modules, connexion/initialisation, détail de vulnérabilité, détail de plan | ✔ testé dans le navigateur |
| 5. Remédiation | Plans, scripts contextualisés, explication par commande, prérequis, objets modifiés, rollback, vérification, 3 modes, quatre yeux, confirmation, détection de modification partielle, export `.ps1` | ✔ logique testée, **exécution réelle non testée** |
| 6. Rapports | Exécutif / technique HTML (impression PDF), CSV, JSON, masquage, comparaison d'audits | ✔ testé (PDF natif : à faire) |
| 7. Sécurité | RBAC, argon2id, JWT, verrouillage, journal d'audit chaîné, anti-injection PowerShell, aucun secret AD stocké | ✔ testé |

### Itération 4 : lot 5 du rattrapage PingCastle (10 contrôles, 2 contrôles étendus)

**Couverture : 147 règles complètement, 14 partiellement, 30 non couvertes, sur 191.** Avant ce lot : 135 complètes et 13 partielles.

* **Scripts et fichiers déployés** :
  * nouveau module de collecte `file_acls` : ACL NTFS des scripts (scripts.ini, psscripts.ini, scriptPath) et des fichiers des préférences GPO (Files.xml) ;
  * ADS-GPO-023 signale ceux qu'un compte non privilégié peut modifier ;
  * ADS-GPO-020 couvre aussi les fichiers déployés depuis l'extérieur du domaine.
* **Comptes** :
  * secrets des comptes à carte à puce jamais renouvelés, et rotation automatique désactivée ;
  * groupe de migration `<domaine>$$$` résiduel ;
  * mot de passe des comptes de cluster figé ;
  * clé du compte SSO Microsoft Entra (AZUREADSSOACC) de plus de 30 jours.
* **Annuaire** :
  * ACE de contrôle total de Key Admins sur la racine (adprep 2016, KB 4469393) ;
  * menus contextuels de l'annuaire lançant un programme externe ;
  * contexte Exchange ajouté à ADS-ACL-001.
* **Exploitation** :
  * ancienneté de la dernière sauvegarde de chaque partition (dSASignature) ;
  * stratégie d'audit des DC : 12 sous-catégories, audit avancé ou hérité.
* **Faux positifs évités** : les objets de cluster et AZUREADSSOACC ne sont plus jugés sur leur dernière connexion, conformément aux recommandations de Microsoft.

### Itération 3 : suite du rattrapage de PingCastle (lot 4, 18 contrôles)

**Couverture : 135 règles complètement, 13 partiellement, 43 non couvertes, sur 191.** Avant ce lot, elle était de 109 + 19 partielles.

* **RODC (6)** :
  * comptes privilégiés autorisés à la mise en cache, secrets privilégiés déjà mis en cache ;
  * liste « jamais réplicables » incomplète ;
  * groupes Allowed / Denied RODC non conformes ;
  * comptes krbtgt de RODC orphelins.
* **Comptes et identités (5)** :
  * collision d'UPN avec un autre compte (élevé si la cible est Tier 0) ;
  * dNSHostName usurpant un DC (critique, CVE-2022-26923) ;
  * mot de passe LAPS lisible par l'utilisateur qui a joint le poste ;
  * délégation vers krbtgt (critique) ;
  * administrateurs dotés d'une messagerie.
* **Annuaire et DNS (5)** : OU non protégées contre la suppression, membres non standard du groupe pré-Windows 2000, schéma Java, transferts de zone ouverts, création d'enregistrements DNS par tous les utilisateurs.
* **GPO (2)** : absence de restriction d'ouverture de session des administrateurs du domaine (tiering), scripts hébergés hors du domaine.
* **PKI** : ADS-PKI-006 couvre maintenant les racines de confiance, les autorités intermédiaires (AIA) et le magasin NTAuth, ainsi que les clés DSA et les exposants RSA faibles.

Changements de comportement :
* ADS-INF-016 compte désormais les DC **inscriptibles** : un DC et un RODC ne constituent pas une redondance.
* ADS-INF-024 ne signale pas « Domain Computers », qui est la restriction recommandée.

Règles volontairement reportées, faute de référence officielle confirmée (pour éviter tout faux « conforme ») :
* audit des DC (GUID des sous-catégories d'audit avancé) ;
* proxy utilisateur et épinglage TLS de WSUS (noms des valeurs de registre) ;
* console de récupération (clé de registre).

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
* **Génération de remédiation** : 380 scripts générés sur le labo vulnérable, dont 105 actions exécutables. Ils n'utilisent que des cmdlets réelles (liste blanche testée), visent l'émulateur PDC et produisent un résultat structuré `ADS-RESULT:`. Les modifications de dSHeuristics et des modèles de certificats relisent la valeur avant d'écrire, et s'arrêtent si elle a changé depuis l'audit.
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
| `backend/tests/test_checks.py` | 153 tests : chaque contrôle (labo vulnérable et labo durci), escalade de sévérité, données manquantes, DC injoignable, valeurs par défaut du registre, Entra Connect, reproductibilité, cas limites ADCS, RODC illisibles ou retirés, snapshots d'anciens collecteurs, audit hérité ou avancé, objets de cluster et SSO | ✔ |
| `backend/tests/test_gpo_parse.py` | 8 tests : `Registry.pol` (types, directives de suppression, fichiers malformés), `GptTmpl.inf` (UTF-16 avec BOM, UTF-8), GPO illisible signalée | ✔ |
| `backend/tests/test_security.py` | 16 tests : littéraux PowerShell et injection, conformité de toutes les remédiations générées, collecteur sans verbe d'écriture, absence de fonctionnalités PowerShell 6+ | ✔ |
| `backend/tests/test_powershell_syntax.py` | 3 tests : analyse syntaxique du collecteur, de tous les scripts générés et de l'export de plan ; vérification que le contrôle détecte bien les erreurs | ✔ |
| `backend/tests/test_api.py` | 17 tests de bout en bout : authentification, RBAC, import, constats, comparaison, workflow de remédiation, rapports, paramètres, journal d'audit | ✔ |
| Frontend | `npm run typecheck`, `npm run build` | ✔ |

Total backend : **197 tests réussis**.

## Prochaines étapes

1. **Valider sur un domaine de laboratoire Windows** (Windows Server 2019, 2022 et 2025, RSAT, ADCS). Exécuter le collecteur, comparer avec PingCastle, corriger les écarts, puis exécuter chaque type de remédiation et son rollback.
2. **Combler la suite des écarts PingCastle** ([PINGCASTLE_COVERAGE.md](PINGCASTLE_COVERAGE.md)) :
   * RODC : écriture du RODC sur SYSVOL ;
   * contenu des GPO restant : préférences Groups.xml, ASR, options des dossiers, services Bureau à distance, WSUS et blindage Kerberos (après confirmation des références) ;
   * ADCS côté serveur : ESC6, ESC8, LDAPS/TLS ;
   * Exchange ;
   * MS14-068 et MS17-010.
3. **Module de chemins d'attaque** (graphe : appartenances, ACE, délégations, sessions), qui permettra d'implémenter ADS-ACL-009.
4. **Génération PDF native**.
5. **Déploiement Windows** : service, gMSA, HTTPS, PostgreSQL.
6. **Moteur de recommandation LLM optionnel** : lecture seule, données pseudonymisées.
