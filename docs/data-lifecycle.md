# Data lifecycle: what deletion removes, what stays, and for how long

This page says what happens to stored data at the end of its life: a deleted secret, the old
versions of a secret, and the personal data of a purged user. It is the customer-facing summary
of ADR-032 ("Decision note 2026-12-25"); what each project child does on delete, restore and
purge is in [project-soft-delete-lifecycle.md](project-soft-delete-lifecycle.md). Every statement
below was checked against the code on `origin/main` `f83c692a2` (2026-12-26); the file named next
to it is where.

## Deleting a secret: what we promise

> A deleted secret can be restored for the retention period (30 days by default). After that, if
> the purge job is enabled (it is off by default), the secret and all its versions are removed from
> the live database. Copies remain in every backup taken before the purge, for as long as you keep
> those backups, and in any system the value was exported or synced to. The audit trail keeps the
> record that the secret existed and who used it.

Nothing stronger than this is promised. In practice:

- **The purge is opt-in.** `purge.enabled` defaults to false (ADR-032); with it off, a deleted
  secret stays in the recycle bin, restorable, until you purge it. While a legal hold applies the
  purge skips its run. The retention period is `soft_delete.retention_days` (default 30,
  `internal/config/config_retention.go`) or the secret's own override, frozen at deletion
  (ADR-032, amendment RETENTION-1).
- **What the purge removes.** The secret node, all its versions (the encrypted values), its
  dependency edges and ACL grants, in one transaction (`PurgeDeletedSecretsBefore`,
  `internal/storage/store/local_purge.go`).
- **Backups.** A backup archive holds the database and the wrapped DEK, and opens with the master
  passphrase (or KMS key) that was current when it was taken. No purge, DEK rotation or passphrase
  change made later reaches it ([known limitations](operator/known-limitations.md), "A backup
  archive is bound to the master passphrase it was taken under"). Keyorix does not expire archives:
  you decide how long they are kept. A value is destroyed only when the last archive taken before
  its purge is destroyed.
- **The database files.** A purge is a row delete. On SQLite (WAL mode, `secure_delete` not set,
  `internal/storage/factory_local.go`) the deleted rows stay in free pages of the database file
  until SQLite reuses those pages or a `VACUUM` rebuilds the file, and old page images stay in the
  WAL until a checkpoint; on PostgreSQL the rows stay as dead
  tuples until vacuum, and in WAL archives and replicas for their own retention. Keyorix runs no
  `VACUUM` after a purge. The values in those pages are encrypted under the DEK, so they matter
  together with a copy of the key files.
- **Copies outside Keyorix.** Values exported, synced (External Secrets, the Kubernetes operator)
  or read by an application are not touched by a purge.
- **A value that leaked** is rotated at its source. Deleting it in Keyorix does not end its life
  in the copies above. After a leaked master passphrase follow
  [key-rotation-runbook.md](operator/key-rotation-runbook.md#leaked-master-passphrase-the-response-in-order).

## Old secret versions

By default every version of a secret is kept until the secret itself is purged. Updating or
rotating a secret adds a version; the previous value stays stored, encrypted, as an older version.
So rotation after a leak gives the secret a new current value but does not end the storage life of
the leaked one: it stays in `secret_versions`, and in every backup, until it is removed.

Decided (Andrei, 2026-12-25, audit FABLE-INFOSEC-DATA-1 finding F14): keep all versions by
default, with an optional count limit (keep-N, no keep-days) whose lowest value is 2, and an
explicit operator command that removes old versions after a leak. Since INFOSEC-VERSION-RETENTION-1
(2026-12-29) old versions are removed in three places: the secret purge above
(`PurgeDeletedSecretsBefore`, `internal/storage/store/local_purge.go`), the version limit
(`secrets.keep_versions` or a project's `keep_versions`, applied in the transaction of each new
version) and `keyorix secret purge-old-versions` (`PruneSecretVersions`,
`internal/storage/store/local_secret_version_prune.go`). None of them reaches a backup or archive
taken earlier. Operator guide: [operator/secret-version-retention.md](operator/secret-version-retention.md).

## Personal data in audit rows after a user is purged

When a user is purged (ADR-032 purge job), the account and everything that grants access or holds
second-factor material are deleted (`PurgeDeletedUsersBefore` and `purgeUserReferences`,
`internal/storage/store/local_purge.go`, `local_purge_user_refs.go`). The records of what the user
did are kept and keep naming them:

- `audit_events`: the user id (`user_id`, and `impersonated_by` / `acting_as` for impersonated
  actions), the IP address and the description. Descriptions can carry the username; the deletion
  event itself writes `deleted user <id> (<username>)` (`internal/core/users.go`, `DeleteUser`).
- `secret_access_logs`: who read which secret (`accessed_by`, the username), the IP address and the
  user agent.
- `api_call_logs`: the user id, the IP address and the user agent of each request.

On what ground: the audit trail is append-only and hash-chained (ADR-029). Deleting or rewriting a
row breaks the chain's verification and the record of who did what; the purge therefore never
touches these rows (`backupfmt.HistoricalReferences`, `internal/backupfmt/historical_refs.go`,
gives the reason per column). The legal ground for keeping this personal data after an erasure
request is **to be confirmed by counsel**; this page does not state one.

How it is removed: audit retention is the only removal. `audit_events` rows go only through the
explicit, audited purge `POST /api/v1/admin/jobs/purge-audit-logs` (`system.write`, at least 7 days
kept, [AUDIT-LOG-PROVISIONS.md](compliance/AUDIT-LOG-PROVISIONS.md) section 5); if nobody runs it,
they are kept for ever. `secret_access_logs` and `api_call_logs` have no removal path today: no
code deletes their rows. All three are in every backup taken while the rows existed.
