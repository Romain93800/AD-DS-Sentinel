# AD Sentinel

Plateforme d'audit, de supervision et de remédiation de la sécurité Active Directory.

* **Collecte en lecture seule** (PowerShell, module ActiveDirectory / GroupPolicy, LDAP/ADSI) → snapshot JSON versionné.
* **Moteur d'analyse modulaire** : 137 contrôles (134 implémentés) en 8 catégories, dont les GPO (contenu des stratégies), ADCS (ESC1-4, ESC9) et les RODC, chacun avec preuves, objets concernés, recommandations et références. Couverture PingCastle détaillée dans [docs/PINGCASTLE_COVERAGE.md](docs/PINGCASTLE_COVERAGE.md).
* **Centre de remédiation** : scripts PowerShell générés pour chaque objet, explication commande par commande, rollback, vérification, approbation (quatre yeux), exécution contrôlée et journalisée.
* **Rapports** exécutif / technique (HTML imprimable en PDF), CSV, JSON ; comparaison entre audits.

Documentation : [Architecture](docs/ARCHITECTURE.md) · [Sécurité](docs/SECURITY.md) · [Schéma du snapshot](docs/SNAPSHOT_SCHEMA.md) · [Catalogue des contrôles](docs/CHECKS.md) · [Couverture PingCastle](docs/PINGCASTLE_COVERAGE.md) · [État du projet](docs/STATUS.md)

Les deux catalogues se régénèrent avec `.venv/bin/python scripts/gen_docs.py`.

## Démarrage (développement)

Prérequis : Python 3.12+, Node.js 20+ (une copie locale est utilisée dans `.tools/node` sur le poste de développement).

```bash
# Backend
cd backend
python3.12 -m venv ../.venv && ../.venv/bin/pip install -e ".[dev]"
../.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
```

```bash
# Frontend (autre terminal)
cd frontend
npm install
npm run dev        # http://127.0.0.1:5173 (proxy /api → 127.0.0.1:8000)
```

Au premier lancement, l'interface demande de créer le compte administrateur de la plateforme.

### Tests

```bash
cd backend && ../.venv/bin/python -m pytest -q
```

Les tests `test_powershell_syntax.py` analysent la syntaxe du collecteur et de tous les scripts générés avec PowerShell
(`ADS_TEST_PWSH`, sinon `.tools/pwsh/pwsh`, sinon `pwsh` dans le PATH) ; ils sont ignorés si PowerShell est absent.

```bash
cd frontend && npm run typecheck && npm run build
```

## Collecter les données d'un domaine

### Mode live (serveur Windows membre du domaine)

Le backend détecte `powershell.exe` / `pwsh` et le module ActiveDirectory (RSAT). Le bouton **Collecte live** lance alors
`collector/Invoke-ADSentinelCollector.ps1` sous l'identité du service (compte de lecture, idéalement un gMSA).

### Mode hors-ligne (import)

Sur un poste d'administration membre du domaine, avec RSAT :

```powershell
.\collector\Invoke-ADSentinelCollector.ps1 -OutputPath .\snapshot.json
# options : -Server dc01.contoso.local  -Modules users,computers,acls  -SkipHostChecks
```

Puis **Évaluation sécurité → Importer un snapshot**. Le collecteur n'effectue aucune écriture (vérifié par un test statique).
Si la stratégie d'exécution est `AllSigned`, signez les scripts avec votre certificat de signature de code : AD Sentinel ne contourne jamais la stratégie d'exécution.

## Configuration (variables d'environnement)

| Variable | Défaut | Rôle |
|---|---|---|
| `ADS_DATA_DIR` | `backend/data` | Base SQLite, snapshots, scripts d'exécution, secret JWT |
| `ADS_DATABASE_URL` | SQLite dans `ADS_DATA_DIR` | ex. `postgresql+psycopg://…` en production |
| `ADS_JWT_SECRET` | généré (fichier 0600) | Secret de signature des jetons |
| `ADS_POWERSHELL_PATH` | auto | Chemin explicite de `powershell.exe` / `pwsh` |
| `ADS_CORS_ORIGINS` | `["http://localhost:5173", …]` | Origines autorisées |
| `ADS_COLLECTOR_TIMEOUT_SECONDS` / `ADS_REMEDIATION_TIMEOUT_SECONDS` | 3600 / 600 | Délais d'exécution |

## Rôles

| Rôle | Droits |
|---|---|
| Lecteur | Consultation |
| Auditeur | + audits, rapports, diagnostics en lecture seule |
| Opérateur | + préparation et export de plans de remédiation |
| Administrateur | + approbation, exécution, rollback, paramètres, utilisateurs, journal d'audit |
