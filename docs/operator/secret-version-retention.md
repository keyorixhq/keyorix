# Old secret versions: the version limit and removing old versions

Every update or rotation of a secret stores a new version and keeps the previous one, encrypted,
as an older version. By default every version is kept until the secret itself is purged (decision
of 2026-12-25, [data-lifecycle.md § Old secret versions](../data-lifecycle.md#old-secret-versions)).

**Rotation does not end the storage life of the old value.** After a leak, rotating the secret
gives it a new current value, but the leaked value stays in the database as an older version.
Remove it with the command below.

**Backups and archives keep earlier versions.** Neither the version limit nor the command reaches
a backup, a database archive, a replica snapshot or any other copy taken before the removal. Those
copies hold every version they were taken with, by design. Retire or replace them by your own
backup policy if a removed value must be gone from them too.

## The version limit (keep the newest N)

Off by default. Two places set it:

- `secrets.keep_versions` in the server config, the default for every project
  ([configuration](../configuration.d/secrets__keep_versions.md)):

  ```yaml
  secrets:
    keep_versions: 5
  ```

- `keep_versions` on a project, which wins over the server value:

  ```
  curl -X PUT https://keyorix.example/api/v1/projects/7 \
    -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    -d '{"name": "payments", "keep_versions": 3}'
  ```

  Omit the field to leave the project's limit as it is; send `null` to make the project follow
  `secrets.keep_versions` again. Changing it needs `roles.assign` at the project, as changing the
  project's MFA requirement does. The project value replaces the server value, larger or smaller.
  A project cannot turn the limit off while the server value is set: `null` means "follow the
  server".

The lowest value is **2**. The server refuses to start with `secrets.keep_versions` set to 0, 1 or
a negative number, and a project edit with such a value answers 400. The previous version must stay
for a rollback and for clients that have not picked up the new value yet.

With a limit N in effect, each write that creates a version (update, rotation, rollback) removes the
versions older than the newest N, in the same database transaction, and records one audit event,
`secret.versions_pruned`, with the number removed and N. It never records a value. There is no
scheduler: a secret that is not written keeps the versions it has until its next write, so lowering
the limit removes nothing at once. Comments on a removed version are removed with it; access-log
rows keep the version number they recorded.

During a rolling upgrade an older server (schema epoch below 20) ignores the limit and keeps every
version; the next write through an upgraded server applies it.

## Removing every old version of one secret (after a leak)

```
keyorix secret purge-old-versions --id 42 --confirm
```

or over REST:

```
curl -X POST https://keyorix.example/api/v1/secrets/42/versions/purge-old \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"confirm": true}'
```

It removes every version of the secret except the current one, with their comments, and answers
`{"removed": <count>, "current_version": <n>}`. Without `confirm: true` (`--confirm`) it answers 400
and removes nothing. It needs the permission that rotating the secret needs (`secrets.write` on the
secret, with the rotate action). It records `secret.old_versions_purged` with the number of versions
removed, in the same transaction; if the audit write fails nothing is removed (503). It cannot be
undone, and a rollback to a removed version is no longer possible.

While a deployment-wide legal hold is active, versions are not removed: the purge command answers 409
(`refusing to purge: a deployment-wide legal hold is active`) and removes nothing, and the version
limit's trim is skipped, so a write still stores its new version and the older versions stay. The
first write after the hold is lifted trims them. Lift the hold (`keyorix legal-hold lift`) first when
a leak requires the purge.

The order after a leaked value:

1. Rotate the secret at its source and in Keyorix (`keyorix secret rotate`).
2. Remove the old versions: `keyorix secret purge-old-versions --id <id> --confirm`.
3. Deal with backups and archives taken while the leaked value was stored (see above).
