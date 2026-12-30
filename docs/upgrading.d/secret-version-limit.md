## Optional version limit and removing old secret versions (schema epoch 21)

Nothing changes unless you opt in: every secret version is still kept by default.

- The upgrade adds the nullable column `projects.keep_versions` and moves the schema epoch from 20
  to 21. The compatibility floor stays 16, so a rolling upgrade from an epoch 16 to 20 binary works;
  an older replica ignores the limit and keeps every version until the next write through an
  upgraded replica applies it. Rolling back to a binary below the floor still needs a pre-upgrade
  backup ([upgrade-rollback.md](../operator/upgrade-rollback.md)).
- New config key `secrets.keep_versions`. Unset keeps every version. When set it must be 2 or
  more: the server refuses to start with 0, 1 or a negative value. With it set, the first update or
  rotation of each secret after the upgrade removes the versions older than the newest N, so set it
  only once you no longer need older versions for a rollback.
- New command `keyorix secret purge-old-versions --id N --confirm`
  (`POST /api/v1/secrets/{id}/versions/purge-old`) removes every version except the current one.
  Backups and archives taken earlier keep the removed versions.

Operator guide: [secret-version-retention.md](../operator/secret-version-retention.md).
