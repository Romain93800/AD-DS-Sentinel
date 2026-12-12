# Schéma du snapshot (version 1.x)

Source de vérité : `backend/app/collector/snapshot.py` (modèles Pydantic, champs supplémentaires tolérés).
Le snapshot est produit par `collector/Invoke-ADSentinelCollector.ps1` (JSON UTF-8, gzip accepté à l'import).

## Règles

* `schema_version` : `MAJEUR.MINEUR`. L'import refuse un majeur différent de `1` ; les ajouts mineurs sont rétrocompatibles.
* `collection.<module>.status` ∈ `ok | partial | failed | skipped`. Un contrôle dont un module requis n'est pas `ok`/`partial` est **non évalué**.
* Les dates sont en ISO 8601 (UTC). L'heure de référence de l'analyse est `collector.finished_at` (reproductibilité).
* Valeur `null` = inconnue / non collectée. Un champ ajouté après coup (ex. `supported_enc_types` des approbations) est distingué d'une valeur absente grâce à la liste des champs présents (`model_fields_set`) : un ancien snapshot donne « non évalué ». Exception : pour le registre des DC, `host.registry_ok = true` et une valeur `null` signifient « clé absente » (valeur par défaut de l'OS appliquée par le contrôle).
* Taille maximale à l'import : 512 Mio (configurable).

## Racine

| Clé | Type | Module collecteur | Contenu |
|---|---|---|---|
| `schema_version` | string | — | ex. `"1.0"` |
| `collector` | objet | — | `version`, `host`, `run_as`, `ps_version`, `server`, `started_at`, `finished_at` |
| `collection` | map module → statut | — | `status`, `duration_ms`, `error`, `warnings[]`, `count` |
| `domain` | objet | `domain` (obligatoire) | `dns_root`, `netbios_name`, `distinguished_name`, `sid`, `forest`, `domain_mode`, `forest_mode`, `pdc_emulator`, `machine_account_quota`, `ds_heuristics`, `recycle_bin_enabled`, `tombstone_lifetime`, `laps_legacy_schema`, `laps_windows_schema`, `sysvol_replication`, `dfsr_migration_state`, `java_schema`, `smartcard_pwd_rotation`, `backups[]` (`partition`, `last_backup`, `read`), `migration_groups[]`, `display_specifier_commands[]` (`dn`, `attribute`, `value`) |
| `password_policy` | objet | `password_policy` | `min_length`, `complexity_enabled`, `reversible_encryption`, `lockout_*`, `max_age_days`, `min_age_days`, `history_count` |
| `fine_grained_policies[]` | objets | `password_policy` | idem + `name`, `precedence`, `applies_to[]` |
| `domain_controllers[]` | objets | `domain_controllers` | `name`, `hostname`, `site`, `os`, `os_version`, `ipv4`, `is_global_catalog`, `is_read_only`, `fsmo_roles[]`, `host` (voir ci-dessous), `rodc` (RODC uniquement : `reveal_on_demand[]`, `never_reveal[]`, `revealed_users[]`, `krbtgt_link`, `managed_by`) |
| `users[]` | objets | `users` | `sam`, `dn`, `sid`, `enabled`, `uac`, `last_logon`, `pwd_last_set`, `when_created`, `spns[]`, `admin_count`, `supported_enc_types`, `allowed_to_delegate_to[]`, `rbcd_principals[]`, `member_of[]`, `primary_group_id`, `sid_history[]`, `sensitive_attributes[]` (noms uniquement), `upn`, `mail`, `script_path` |
| `computers[]` | objets | `computers` | `name`, `sam`, `dn`, `sid`, `enabled`, `uac`, `dns_hostname`, `os`, `os_version`, `last_logon`, `pwd_last_set`, `spns[]`, délégations, `laps_legacy`, `laps_windows`, `creator_sid` (mS-DS-CreatorSID), `owner_sid` (propriétaire, relevé seulement si `creator_sid` est renseigné) |
| `service_accounts[]` | objets | `service_accounts` | gMSA/MSA/dMSA : `kind`, `password_readers[]` (SID) |
| `privileged_groups[]` | objets | `privileged_groups` | `key` (ex. `domain_admins`), `name`, `dn`, `sid`, `direct_members[]`, `effective_members[]` (avec `path` d'imbrication). Contient aussi deux groupes non privilégiés utilisés par les contrôles : `pre_windows_2000` (S-1-5-32-554) et `replicator` (S-1-5-32-552) |
| `trusts[]` | objets | `trusts` | direction, type, filtrage SID, authentification sélective, `trust_attributes`, `supported_enc_types` (msDS-SupportedEncryptionTypes du TDO), `when_changed` |
| `ous[]` | objets | `ous` | `dn`, `name`, `block_inheritance`, `links[]` (`gpo_id`, `enabled`, `enforced`) |
| `gpos[]` | objets | `gpos` | `id`, `name`, `status`, `modified`, `links[]`, `permissions[]` (trustee SID, droit) |
| `gpo_settings[]` | objets | `gpo_settings` | `gpo_id`, `gpttmpl` (base64 de `Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf`), `machine_registry_pol` (base64 de `Machine\Registry.pol`), `machine_scripts` / `machine_psscripts` / `user_scripts` / `user_psscripts` (base64 des fichiers `scripts.ini` / `psscripts.ini`), `machine_audit_csv` (audit avancé), `machine_files` / `user_files` (préférences Files.xml) ; fichiers > 1 Mio ignorés (avertissement) ; analysés par `app/engine/gpo_parse.py` |
| `gpp_passwords[]` | objets | `gpp` | `gpo_id`, `file`, `element`, `account_name`, `changed` — **jamais** le `cpassword` |
| `acls[]` | objets | `acls` | `dn`, `object_type`, `owner_sid`, `aces[]` (`trustee_sid`, `rights`, `type`, `object_type` GUID, `is_inherited`…) — ACE de lecture pure exclues |
| `cert_authorities[]` | objets | `adcs` | autorité d'entreprise : `name`, `dn`, `dns_hostname`, `templates[]` (modèles publiés), `certificates[]` (`subject`, `thumbprint`, `signature_algorithm`, `signature_oid`, `key_algorithm`, `key_size`, `not_after`, décodés par le collecteur : le certificat brut n'est pas stocké) |
| `deployed_file_acls[]` | objets | `file_acls` | `path`, `kind` (`script` / `file`), `source` (`gpo:<id>` / `user:<sam>`), `exists`, `owner_sid`, `aces[]` (droits d'écriture uniquement : `trustee_sid`, `rights`, `mask`, `type`, `is_inherited`) |
| `cert_stores[]` | objets | `adcs` | certificats publiés dans la forêt : `kind` (`root` = CN=Certification Authorities, `aia`, `ntauth`), `name`, `dn`, `certificates[]` (même format, avec `key_exponent`) |
| `cert_templates[]` | objets | `adcs` | `name`, `dn`, `schema_version`, `name_flag`, `enrollment_flag`, `ra_signature`, `ekus[]`, `application_policies[]`, `published_by[]`, `acl` (même format que `acls[]`) |
| `sites[]`, `subnets[]` | objets | `sites` | topologie |
| `replication_failures[]` | objets | `replication` | serveur, partenaire, nombre d'échecs, dernière erreur |
| `dns_zones[]` | objets | `dns` | zone, mise à jour dynamique, intégration AD, `secure_secondaries` (transferts de zone) |
| `dns_zone_acls[]` | objets | `dns_acls` | DACL des zones intégrées à AD (DomainDnsZones, ForestDnsZones, CN=MicrosoftDNS,CN=System), même format que `acls[]` |

### `domain_controllers[].host`

Collecté par `Invoke-Command` sur chaque DC (désactivable avec `-SkipHostChecks`) :
`reachable`, `error`, `registry_ok`, `registry` (`LDAPServerIntegrity`, `LdapEnforceChannelBinding`, `LmCompatibilityLevel`,
`NoLMHash`, `RestrictNTLMInDomain`, `RestrictAnonymous`, `RestrictAnonymousSAM`, `EveryoneIncludesAnonymous`, `RestrictNullSessAccess`, `RefusePasswordChange`), `smb` (`enable_smb1`, `require_signing`), `spooler` et `webclient` (`status`, `start_type` ; `Absent` si le service n'est pas installé),
`last_hotfix` (`id`, `installed_on`), `ldap_unsigned_binds_24h` et `ldap_simple_binds_no_ssl_24h` (événement 2887).
