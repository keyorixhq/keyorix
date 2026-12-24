## Audit hash version 3: schema epoch 15; old replicas fail closed during a rollout

This release adds the column `audit_events.hash_version` and raises the schema epoch
and its compatibility floor to 15. The column is nullable, so PostgreSQL adds it
without rewriting the table, and existing rows are not changed or re-hashed.

- **An older replica that is still running fails closed; it no longer breaks the chain.**
  An older server writes audit rows without `hash_version`, and verification reports
  such a row after a version 3 row as BROKEN, a break that cannot be repaired in place.
  On PostgreSQL the first server of this release to start installs a trigger on
  `audit_events` that refuses that row (#6027). From then on an older replica behaves as
  it does when its audit store is unreachable. No row without `hash_version` is stored.
  The epoch-15 floor already makes an older binary refuse to start on an upgraded database.
  - **v0.97.0:** a change whose audit row it writes in the same transaction (secret
    create, update, delete, suspend and the other audited mutations), and a secret value
    read, fail with HTTP 503 (`audit_unavailable`, `Retry-After`) and the change rolls
    back with the refused row. An event it writes after the operation has already
    succeeded is not written, and its log shows `SECURITY: failed to persist audit event`.
  - **v0.96.x and earlier:** a secret value read fails (HTTP 500, "Failed to record audit
    trail"), but those releases write a change's audit row only after the change has
    committed, so the change (a secret create or update, for example) succeeds and its
    audit event is lost; the log shows `SECURITY: failed to persist audit event` for each
    one. Verification still reports VALID, because nothing was appended.
- **What you still have to do: replace every older replica.** A plain rolling upgrade
  (Helm `RollingUpdate` with `server.replicas` greater than 1) is now safe for the chain,
  but each old pod serves those errors, and leaves those events out of the trail, until
  it is replaced. **From v0.96.x or earlier**, where the lost events are changes that did
  happen, stop every old replica before the first server of this release starts (scale
  the deployment to zero, then upgrade), or count the `SECURITY: failed to persist audit
  event` lines in the old pods' logs as the record of what the trail is missing. Let the
  rollout finish (`kubectl rollout status deployment/<release>-keyorix-server`) and do not
  pause it, or pin an old replica, while the new version serves. The server logs of an old
  pod show the trigger's message, `refusing an audit row without hash_version after a row
  with hash_version 3`. Other orchestrators: replace every old server process; the order
  no longer matters for the chain.
- **Afterwards**, `keyorix-server admin verify-audit` (or `keyorix audit verify`) reports
  VALID.
- **SQLite** is a single process, so no older binary appends next to the new one, and the
  trigger is not installed there.
- Rows written before the upgrade keep `hash_version` NULL and verify as before.
  Their `machine_identity_id` is still recoverable but not tamper-evident; rows written
  after the upgrade hash it. A backup holding them restores as before: the trigger lets
  through NULL rows that come before the first versioned row.
- `keyorix-auditverify` from this release verifies databases and archives from earlier
  releases (the missing column reads as NULL). An older `keyorix-auditverify` reports a
  database holding version 3 rows as BROKEN; upgrade the verifier together with the
  server.

**Rollback.** v0.97.0 (schema epoch 10) is a released version. Once a server from this
release has started on a database, v0.97.0 and every other release below schema epoch 15
refuses to start on it (the floor), and that cannot be undone in place. The only way
back is to restore a backup taken **before** the upgrade (`keyorix-server admin backup
--output <path>`, run with the old version just before you upgrade) and run the old
version on the restored database. Take that backup first.
