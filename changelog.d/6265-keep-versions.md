### Added

- Optional version limit: `secrets.keep_versions` (server default) and a project's `keep_versions`
  (`PUT /api/v1/projects/{id}`, needs `roles.assign`) keep the newest N versions of each secret.
  Off by default (every version is kept); the lowest value is 2, and 0 or 1 is refused with the
  reason. Older versions are removed in the transaction of the write that creates a new version and
  audited by count (`secret.versions_pruned`). Schema epoch 20 (`projects.keep_versions`).
- `keyorix secret purge-old-versions --id N --confirm` and
  `POST /api/v1/secrets/{id}/versions/purge-old` (`{"confirm": true}`) remove every version of a
  secret except the current one, after a leaked value. Needs the permission to rotate the secret;
  audited as `secret.old_versions_purged` with the count. Rotation alone keeps the old value, and
  backups and archives taken earlier keep the removed versions.
  See `docs/operator/secret-version-retention.md`.
