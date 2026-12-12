# AD Sentinel — Architecture technique

## 1. Principes directeurs

| Principe | Traduction concrète |
|---|---|
| **Lecture seule par défaut** | La collecte n'utilise que des cmdlets `Get-*`, des lectures LDAP/ADSI, la lecture du registre distant et de SYSVOL. Un test automatisé interdit tout verbe d'écriture dans `collector/`. |
| **Aucun faux résultat** | Une vulnérabilité n'existe que si un contrôle l'a déduite d'une donnée collectée. Une donnée manquante produit l'état `not_evaluated`, jamais `fail`. Les contrôles non codés sont affichés « Non implémenté ». |
| **Preuve systématique** | Chaque constat contient : la commande de collecte, le chemin de la donnée dans le snapshot, les valeurs brutes et l'empreinte SHA-256 du snapshot. |
| **Séparation lecture / écriture** | Collecte (compte de lecture) et remédiation (compte d'administration, exécution explicite) sont deux chemins de code et deux rôles distincts. |
| **Humain dans la boucle** | Aucune modification AD sans action approuvée par un rôle `admin`, avec option « quatre yeux » (approbateur ≠ demandeur). |
| **Aucun secret AD stocké** | Le backend s'exécute sous l'identité Windows du service (idéalement un gMSA) : il n'y a pas de mot de passe AD à conserver. |

## 2. Vue d'ensemble

```
┌──────────────────────┐   REST/JSON (JWT)   ┌──────────────────────────────────────────────┐
│  Frontend React/TS   │ ──────────────────▶ │  API FastAPI  (app/api/*)                    │
│  Vite + Tailwind     │                     │  ├─ Sécurité : JWT, RBAC, audit chaîné       │
│  Recharts, Router    │                     │  ├─ Jobs : exécution asynchrone des scans    │
└──────────────────────┘                     │  ├─ Moteur d'analyse (app/engine)            │
                                             │  │    └─ contrôles modulaires (checks/*)     │
                                             │  ├─ Remédiation (app/remediation)            │
                                             │  │    planner → approbation → executor →     │
                                             │  │    verifier → rollback                    │
                                             │  ├─ Reporting (app/reports)                  │
                                             │  └─ Moteur PowerShell (app/powershell)       │
                                             └───────────────┬──────────────────────────────┘
                                                             │ subprocess pwsh/powershell.exe
                                                             │ -NoProfile -NonInteractive -File
                                             ┌───────────────▼──────────────────────────────┐
                                             │  Collecteur PowerShell (collector/)          │
                                             │  modules indépendants, lecture seule         │
                                             │  → snapshot JSON versionné (schema 1.x)      │
                                             └───────────────┬──────────────────────────────┘
                                                             │ LDAP / ADWS / WinRM / SMB
                                                     ┌───────▼────────┐
                                                     │ Active Directory│
                                                     └────────────────┘
Stockage : SQLite (prototype) / PostgreSQL (prod) + snapshots gzip sur disque (data/snapshots).
```

### Le snapshot : contrat central

Le découplage **collecte → snapshot → analyse** est la décision structurante :

* **Mode live** : le backend (sur un serveur Windows membre du domaine) lance le collecteur via le moteur PowerShell.
* **Mode hors-ligne** : un administrateur exécute `collector/Invoke-ADSentinelCollector.ps1` sur un poste d'administration et importe le JSON produit. Utile pour les environnements cloisonnés et pour le développement hors domaine.
* Les contrôles sont des fonctions pures `snapshot → résultat` : testables unitairement, reproductibles, et l'analyse d'un ancien snapshot donne toujours le même résultat (traçabilité).

Le schéma est défini dans `backend/app/collector/snapshot.py` (Pydantic) et documenté dans `docs/SNAPSHOT_SCHEMA.md`. Chaque module du collecteur renseigne `collection.<module>.status` (`ok | partial | failed | skipped`) ; un contrôle dont un module requis n'est pas `ok`/`partial` passe en `not_evaluated`.

## 3. Arborescence

```
.
├── backend/                     API + moteurs (Python 3.12, FastAPI)
│   ├── app/
│   │   ├── main.py              fabrique d'application, montage des routes
│   │   ├── config.py            configuration (variables ADS_*)
│   │   ├── db.py / models.py    SQLAlchemy 2 (SQLite → PostgreSQL)
│   │   ├── schemas.py           modèles d'API Pydantic
│   │   ├── security/            auth (argon2 + JWT), RBAC, journal d'audit chaîné
│   │   ├── collector/           schéma du snapshot, import/validation
│   │   ├── powershell/          exécution sûre, littéraux PS, validation des paramètres
│   │   ├── engine/              cadre des contrôles, registre, scoring, exécution
│   │   │   └── checks/          un fichier par catégorie (A→G)
│   │   ├── remediation/         plans, approbation, exécution contrôlée, vérification
│   │   ├── reports/             HTML / JSON / CSV (PDF : phase 6)
│   │   ├── jobs/                file d'exécution des scans
│   │   └── api/                 routes REST
│   └── tests/                   pytest (fixtures synthétiques, uniquement pour les tests)
├── collector/                   collecteur PowerShell 5.1+ en lecture seule
│   ├── Invoke-ADSentinelCollector.ps1
│   └── modules/*.ps1            un module = une fonction Get-ADS<Module> documentée
├── frontend/                    React 19 + TypeScript + Tailwind 4 + Recharts
└── docs/                        architecture, sécurité, catalogue, état d'avancement
```

## 4. Interfaces entre modules

### 4.1 Collecteur → Backend
`Invoke-ADSentinelCollector.ps1 -OutputPath <fichier.json> [-Server <dc>] [-Modules <liste>] [-SkipHostChecks]`
Sortie : un fichier JSON UTF-8 conforme au schéma ; code retour 0 si au moins le module `domain` a réussi.

### 4.2 Contrôle (engine/base.py)
```python
class Check:
    id, title, category, severity, description, technical_details, risk,
    business_risk, recommendation, references, requires: tuple[str, ...],
    collection_commands: list[str], prerequisites, regression_risk, validation_procedure
    def evaluate(self, ctx: AnalysisContext) -> CheckOutcome      # pur, sans E/S
    def remediation(self, obj: AffectedObject, ctx) -> RemediationStep | None
```
`CheckOutcome` = statut + objets concernés (nom, type, DN, domaine, attribut, valeur actuelle, valeur recommandée) + preuves.

### 4.3 Remédiation
`RemediationStep` = script PowerShell **généré à partir de modèles fixes**, paramètres validés par expressions régulières et injectés exclusivement comme littéraux à guillemets simples échappés ; + script de retour arrière lorsque c'est techniquement possible ; + commande de vérification ; + niveau de risque ; + indicateur `executable` (certaines corrections — krbtgt, FRS→DFSR, migration d'OS — restent des procédures manuelles documentées).

Cycle de vie d'une action : `pending → approved | rejected → running → succeeded | failed | partial → verified | verification_failed → rolled_back`.

### 4.4 API REST (préfixe `/api`)
| Ressource | Rôle minimum |
|---|---|
| `POST /auth/login`, `POST /auth/setup` (premier admin) | — |
| `GET /dashboard` | viewer |
| `GET /checks` (catalogue) | viewer |
| `POST /scans` (live) · `POST /scans/import` (snapshot) | auditor |
| `GET /scans`, `/scans/{id}`, `/scans/compare?a=&b=` | viewer |
| `GET /findings`, `/findings/{id}`, `/objects` | viewer |
| `GET /discovery` | viewer |
| `POST /remediation/plans`, actions, approve/reject/execute/verify/rollback | operator / admin |
| `GET /reports/{scan_id}.{html,json,csv}` | auditor |
| `GET /powershell/status`, `POST /powershell/diagnostics/{id}` | auditor |
| `GET/PUT /settings`, `/users`, `/audit` | admin |

## 5. Rôles (RBAC)

| Rôle | Droits |
|---|---|
| `viewer` | consultation des tableaux de bord, constats, historique |
| `auditor` | + lancer/importer des scans, exports et rapports, diagnostics en lecture seule |
| `operator` | + créer des plans de remédiation, générer et exporter les scripts |
| `admin` | + approuver, exécuter, vérifier, restaurer ; gérer utilisateurs et paramètres |

## 6. Modes de fonctionnement
1. **Analyse uniquement** — l'exécution est désactivée côté serveur (`remediation_mode = analysis`).
2. **Remédiation assistée** — génération, prévisualisation, export des scripts ; pas d'exécution depuis l'application.
3. **Remédiation contrôlée** — exécution possible, uniquement action par action approuvée, avec confirmation explicite (saisie de l'identifiant de l'action).

## 7. Score de sécurité
Score global sur 100 = `100 − Σ pénalités` (plancher 0), une pénalité par contrôle en échec :
critique 20, élevé 10, moyen 4, faible 1. Niveau de risque : ≥ 80 faible, 60–79 moyen, 40–59 élevé, < 40 critique ;
la présence d'un constat critique impose au minimum « élevé ». Un score par catégorie suit la même règle. Les contrôles
`not_evaluated` n'apportent ni pénalité ni bonus et sont signalés comme couverture incomplète.

## 8. Intégration LLM (prévue)
Un service `explain(finding)` en lecture seule pourra produire des explications. Il ne reçoit que des données
pseudonymisées et n'a **aucun** accès au moteur de remédiation : il ne peut ni créer, ni approuver, ni exécuter une action.

## 9. Déploiement cible
Windows Server membre du domaine, service backend sous gMSA disposant des droits de lecture (collecte), compte
d'administration distinct et à privilèges juste-à-temps pour l'exécution des remédiations, frontend servi en statique
derrière IIS/nginx en HTTPS, base PostgreSQL.
