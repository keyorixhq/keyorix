### `storage.encryption.insecure_disable_encryption_at_rest`

`storage.encryption.insecure_disable_encryption_at_rest` (bool, default `false`) lets
`keyorix-server` start with `storage.encryption.enabled` false or not set. Without it the
server refuses to start (exit 78, `encryption at rest: ...`) and
`keyorix-server admin diagnose` prints `[FAIL] encryption at rest`.

```yaml
storage:
  encryption:
    enabled: false
    insecure_disable_encryption_at_rest: true
```

With encryption off, the database stores these in clear: secret values, dynamic-secret admin
DSNs, dynamic-secret lease credentials and notification channel URLs. MFA enrolment is
refused. Anyone who can read the database file or a backup of it can read all of them.

Set the key only for development and tests, or for an existing install whose database was
created without encryption (see the upgrade note *The server refuses to start with encryption
off*). Setting it changes nothing else: the server still logs
`WARNING: storage.encryption.insecure_disable_encryption_at_rest is in effect` at every start
and records the setting in the audited security posture. With `enabled: true` the key has no
effect, and the server logs a warning asking you to remove it.

`admin` commands (`admin encryption init`, `admin migrate`, `admin validate`, ...) load a
config with encryption off whether or not the key is set; only the server start refuses.
