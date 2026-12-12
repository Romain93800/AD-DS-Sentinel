# AD Sentinel — Modèle de sécurité

AD Sentinel manipule l'actif le plus sensible d'un SI. La plateforme est donc conçue pour qu'une compromission de
l'application ne donne **pas** mécaniquement le contrôle du domaine.

## 1. Séparation lecture / écriture

| Chemin | Code | Identité recommandée | Garde-fous |
|---|---|---|---|
| Collecte | `collector/*.ps1`, `app/jobs/scans.py` | gMSA de lecture (utilisateur du domaine, + lecture des DACL ; droits « Event Log Readers » sur les DC pour l'événement 2887) | Verbes d'écriture interdits dans `collector/` (test `test_security.py::test_collector_is_read_only`) ; écriture locale unique du fichier JSON. |
| Remédiation | `app/remediation/service.py` | Compte d'administration distinct, privilèges activés juste-à-temps | Mode `controlled` obligatoire, rôle admin, action approuvée, confirmation `ACTION-<id>`, quatre yeux, journalisation. |
| Diagnostics | `app/api/admin.py` (`DIAGNOSTICS`) | identité de collecte | Liste fermée de commandes `Get-*` ; **aucune saisie libre**. |

Il n'existe **pas** de console PowerShell libre : elle constituerait une primitive d'exécution de code sous l'identité du service.

## 2. Modes de remédiation

| Mode | Génération / export | Approbation | Exécution par la plateforme |
|---|---|---|---|
| `analysis` (défaut) | ✔ | — | ✖ |
| `assisted` | ✔ | ✔ | ✖ (exécution manuelle par un administrateur) |
| `controlled` | ✔ | ✔ | ✔ après confirmation explicite |

Les « procédures manuelles » (ex. rotation krbtgt, migration SYSVOL FRS→DFSR, mise à niveau d'OS) ne sont **jamais**
exécutables depuis la plateforme : elles sont fournies comme scripts documentés à dérouler par un humain.

## 3. Cycle de vie d'une action

```
pending ──approve──▶ approved ──execute(ACTION-id)──▶ running ──▶ succeeded | partial | failed
   └──reject──▶ rejected                                              │
                                                     verify ◀─────────┘ ──▶ verified | verification_failed
                                                     rollback(ROLLBACK-id) ──▶ rolled_back | rollback_failed
```

* **Quatre yeux** (activé par défaut) : l'approbateur doit être différent du demandeur.
* **Détection de modification partielle** : après un échec, le script de vérification (lecture seule) est exécuté ; si l'état a changé, l'action passe en `partial`.
* **Rollback** : quand l'état antérieur est nécessaire, il est capturé par le script de remédiation (`before`) et transmis au script de rollback **comme fichier de données JSON** (`-BeforeStatePath`), jamais par interpolation de code.
* Chaque script est épinglé sur l'émulateur PDC (`$Server = (Get-ADDomain).PDCEmulator`) pour éviter les incohérences de réplication.

## 4. Protection contre l'injection PowerShell

* Toute valeur issue de l'annuaire injectée dans un script passe par `app/powershell/literals.py` :
  validation stricte par type (DN, SID, GUID, nom d'hôte, sAMAccountName, attribut, SPN…) puis littéral
  **entre apostrophes** avec doublement des apostrophes ; caractères de contrôle et apostrophes typographiques Unicode (U+2018–U+201B) refusés.
* Les commentaires générés passent par `comment_safe` (suppression des retours ligne et de `#>`).
* Les scripts sont exécutés par `subprocess` sans shell (`-NoProfile -NonInteractive -File`), avec délai maximal.
* Test : `test_security.py` vérifie que toutes les remédiations générées n'utilisent que des cmdlets réelles d'une liste blanche et respectent les conventions.

## 5. Authentification et autorisations

* Mots de passe applicatifs : argon2id ; politique ≥ 12 caractères, 3 classes ; verrouillage après 5 échecs (15 min).
* Jetons JWT HS256 à durée limitée (8 h par défaut, `ADS_JWT_TTL_MINUTES`) ; secret généré et stocké avec des droits 0600 si non fourni.
* RBAC à 4 rôles ordonnés (`viewer < auditor < operator < admin`), vérifié côté serveur sur chaque route ; l'interface ne fait que refléter ces droits.
* Un administrateur ne peut pas se retirer ses propres droits.

## 6. Traçabilité

* Journal d'audit **chaîné** : chaque entrée contient `sha256(hash_précédent + contenu canonique)`. Toute modification ou suppression est détectée (`/api/audit` renvoie `chain_valid`).
* Journalisés : connexions (réussies / échouées), création de compte, paramètres, imports et collectes, plans, décisions, exécutions (empreinte SHA-256 du script exécuté), vérifications, rollbacks, exports de rapports, diagnostics.
* Les scans référencés par un plan de remédiation ne peuvent pas être supprimés.

## 7. Données sensibles

* **Aucun mot de passe AD n'est stocké** : le service s'exécute sous son identité Windows.
* Le collecteur ne relève que la **présence** d'attributs sensibles (ex. `unixUserPassword`), jamais leur valeur ; pour les GPP, seul l'emplacement du `cpassword` est relevé, le mot de passe n'est ni déchiffré ni stocké.
* Contenu des GPO : seuls `GptTmpl.inf` et `Machine\Registry.pol` sont relevés (paramètres de configuration, sans secret). Les fichiers de préférences contenant des `cpassword` ne sont jamais copiés.
* ADCS : les certificats d'autorité sont décodés dans le collecteur (algorithme, taille de clé, expiration) ; le certificat brut n'est pas conservé.
* Rapports : option de masquage des DN et SID ; export CSV protégé contre l'injection de formules.
* En-têtes HTTP de sécurité sur l'API (`X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`) ; CSP restrictive (`default-src 'none'`) sur les rapports HTML téléchargés. La CSP de l'interface est à poser sur le reverse proxy en production.

## 8. Déploiement recommandé

* Serveur Windows membre dédié (niveau Tier 0 si le mode `controlled` est activé), HTTPS via reverse proxy, PostgreSQL.
* Backend sous gMSA de lecture ; activation du mode `controlled` uniquement pendant des fenêtres de changement, avec un compte d'écriture JIT.
* Signature des scripts du collecteur et des scripts générés si la stratégie d'exécution est `AllSigned`.
