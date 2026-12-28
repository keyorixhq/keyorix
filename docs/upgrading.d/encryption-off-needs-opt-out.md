## The server refuses to start with encryption off

**What changes.** `keyorix-server` no longer starts with `storage.encryption.enabled: false`,
or with no `storage.encryption.enabled` at all (false is its default), unless the config also
sets `storage.encryption.insecure_disable_encryption_at_rest: true`. Before, it started with
one start-up warning (`Encryption is disabled`) and stored secret values, dynamic-secret
admin DSNs, dynamic-secret lease credentials and notification channel URLs in clear
(REDTEAM D-6).

**What you see.** Exit status 78, and on stderr:

```
encryption at rest: storage.encryption.enabled is false or not set: the database would store secret values, dynamic-secret admin DSNs, dynamic-secret lease credentials and notification channel URLs in clear ...
```

`keyorix-server admin diagnose --config <path>` reports the same as
`[FAIL] encryption at rest`.

**Who is affected.** Only installs that run with encryption off. A config written by
`keyorix-server admin init`, the Helm chart, and the shipped Docker and dev configs all set
`enabled: true` and are not affected. Check yours with
`grep -A3 'encryption:' keyorix.yaml`.

**What to do.**

- **An existing install whose database was created with encryption off:** add the key and
  start again; nothing else changes.

  ```yaml
  storage:
    encryption:
      enabled: false
      insecure_disable_encryption_at_rest: true
  ```

  Do **not** switch such an install to `enabled: true`. There is no in-place conversion:
  secret versions written in clear are refused as unreadable once encryption is on
  (`secret version <id> is not encrypted; encryption is enabled`). To move to encryption, set
  up a new install with `enabled: true` and `keyorix-server admin encryption init`, then
  create the secrets in it again.
- **A development or test setup:** add the key, or turn encryption on (`enabled: true`, then
  `keyorix-server admin encryption init`).
- **A config that already sets `enabled: true`:** nothing to do.

With the key set, the server still logs
`WARNING: storage.encryption.insecure_disable_encryption_at_rest is in effect` at every start
and records it in the audited security posture, as before.
