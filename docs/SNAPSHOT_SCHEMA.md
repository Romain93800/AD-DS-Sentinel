# Schéma du snapshot (version 1.x)

Source de vérité : `backend/app/collector/snapshot.py` (modèles Pydantic, champs supplémentaires tolérés).
Le snapshot est produit par `collector/Invoke-ADSentinelCollector.ps1` (JSON UTF-8, gzip accepté à l'import).

## Règles

* `schema_version` : `MAJEUR.MINEUR`. L'import refuse un majeur différent de `1` ; les ajouts mineurs sont rétrocompatibles.
* `collection.<module>.status` ∈ `ok | partial | failed | skipped`. Un contrôle dont un module requis n'est pas `ok`/`partial` est **non évalué**.
* Les dates sont en ISO 8601 (UTC). L'heure de référence de l'analyse est `collector.finished_at` (reproductibilité).
* Valeur `null` = inconnue / non collectée. Exception : pour le registre des DC, `host.registry_ok = true` et une valeur `null` signifient « clé absente » (valeur par défaut de l'OS appliquée par le contrôle).
* Taille maximale à l'import : 512 Mio (configurable).

## Racine

| Clé | Type | Module collecteur | Contenu |
|---|---|---|---|
| `schema_version` | string | — | ex. `"1.0"` |
| `collector` | objet | — | `version`, `host`, `run_as`, `ps_version`, `server`, `started_at`, `finished_at` |
| `collection` | map module → statut | — | `status`, `duration_ms`, `error`, `warnings[]`, `count` |
| `domain` | objet | `domain` (obligatoire) | `dns_root`, `netbios_name`, `distinguished_name`, `sid`, `forest`, `domain_mode`, `forest_mode`, `pdc_emulator`, `machine_account_quota`, `ds_heuristics`, `recycle_bin_enabled`, `tombstone_lifetime`, `laps_legacy_schema`, `laps_windows_schema`, `sysvol_replication`, `dfsr_migration_state` |
| `password_policy` | objet | `password_policy` | `min_length`, `complexity_enabled`, `reversible_encryption`, `lockout_*`, `max_age_days`, `min_age_days`, `history_count` |
| `fine_grained_policies[]` | objets | `password_policy` | idem + `name`, `precedence`, `applies_to[]` |
| `domain_controllers[]` | objets | `domain_controllers` | `name`, `hostname`, `site`, `os`, `os_version`, `ipv4`, `is_global_catalog`, `is_read_only`, `fsmo_roles[]`, `host` (voir ci-dessous) |
| `users[]` | objets | `users` | `sam`, `dn`, `sid`, `enabled`, `uac`, `last_logon`, `pwd_last_set`, `when_created`, `spns[]`, `admin_count`, `supported_enc_types`, `allowed_to_delegate_to[]`, `rbcd_principals[]`, `member_of[]`, `primary_group_id`, `sid_history[]`, `sensitive_attributes[]` (noms uniquement) |
| `computers[]` | objets | `computers` | `name`, `sam`, `dn`, `sid`, `enabled`, `uac`, `dns_hostname`, `os`, `os_version`, `last_logon`, `pwd_last_set`, `spns[]`, délégations, `laps_legacy`, `laps_windows` |
| `service_accounts[]` | objets | `service_accounts` | gMSA/MSA/dMSA : `kind`, `password_readers[]` (SID) |
| `privileged_groups[]` | objets | `privileged_groups` | `key` (ex. `domain_admins`), `name`, `dn`, `sid`, `direct_members[]`, `effective_members[]` (avec `path` d'imbrication) |
| `trusts[]` | objets | `trusts` | direction, type, filtrage SID, authentification sélective, délégation TGT, AES |
| `ous[]` | objets | `ous` | `dn`, `name`, `block_inheritance`, `links[]` (`gpo_id`, `enabled`, `enforced`) |
| `gpos[]` | objets | `gpos` | `id`, `name`, `status`, `modified`, `links[]`, `permissions[]` (trustee SID, droit) |
| `gpp_passwords[]` | objets | `gpp` | `gpo_id`, `file`, `element`, `account_name`, `changed` — **jamais** le `cpassword` |
| `acls[]` | objets | `acls` | `dn`, `object_type`, `owner_sid`, `aces[]` (`trustee_sid`, `rights`, `type`, `object_type` GUID, `is_inherited`…) — ACE de lecture pure exclues |
| `sites[]`, `subnets[]` | objets | `sites` | topologie |
| `replication_failures[]` | objets | `replication` | serveur, partenaire, nombre d'échecs, dernière erreur |
| `dns_zones[]` | objets | `dns` | zone, mise à jour dynamique, intégration AD |

### `domain_controllers[].host`

Collecté par `Invoke-Command` sur chaque DC (désactivable avec `-SkipHostChecks`) :
`reachable`, `error`, `registry_ok`, `registry` (`LDAPServerIntegrity`, `LdapEnforceChannelBinding`, `LmCompatibilityLevel`,
`NoLMHash`, `RestrictNTLMInDomain`), `smb` (`enable_smb1`, `require_signing`), `spooler` (`status`, `start_type`),
`last_hotfix` (`id`, `installed_on`), `ldap_unsigned_binds_24h` et `ldap_simple_binds_no_ssl_24h` (événement 2887).
