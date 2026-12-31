### `secrets.keep_versions`

`secrets.keep_versions` (int, default unset) is the number of most recent versions kept per
secret, for every project that sets no limit of its own. Unset keeps every version, which is
the default.

```yaml
secrets:
  keep_versions: 5
```

When it is set, each write that creates a new version (an update or a rotation) removes the
versions older than the newest `keep_versions`, in the same transaction, and records one audit
event, `secret.versions_pruned`, with the number of versions removed (never a value). There is no
scheduler: a secret that is not written keeps the versions it has until its next write.

The lowest accepted value is 2. The server refuses to start with 0, 1 or a negative number,
because the previous version must stay for a rollback and for clients that have not picked up
the new value yet. Remove the key to keep every version.

A project can set its own limit (`keep_versions` on `PUT /api/v1/projects/{id}`), which wins
over this key. Removed versions are gone from the database only: backups and archives taken
earlier still hold them. See [docs/operator/secret-version-retention.md](../operator/secret-version-retention.md).
