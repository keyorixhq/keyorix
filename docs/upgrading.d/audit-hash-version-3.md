## Audit hash version 3: schema epoch 15, no rolling upgrade

This release adds the column `audit_events.hash_version` and raises the schema epoch
and its compatibility floor to 15. The column is nullable, so PostgreSQL adds it
without rewriting the table, and existing rows are not changed or re-hashed.

- **Stop every older server replica before the first new server starts.** An older
  server would write audit rows without `hash_version` after the new server's version 3
  rows, and verification reports that as BROKEN, because a writer must not downgrade new
  rows to the encoding that leaves the machine actor outside the hash. The epoch-15 floor
  makes an older binary refuse to start on an upgraded database, but a replica that was
  already running keeps writing until it is stopped.
- Rows written before the upgrade keep `hash_version` NULL and verify as before.
  Their `machine_identity_id` is still recoverable but not tamper-evident; rows written
  after the upgrade hash it.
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

**Helm with `server.replicas` greater than 1.** The chart renders `RollingUpdate` for
more than one replica, so a plain `helm upgrade` starts a new pod while the old pods
still serve. An old pod then writes rows without `hash_version` after the new pod's
version 3 rows, the chain reads BROKEN, and that break cannot be repaired in place
([operator/audit-chain-break-runbook.md](../operator/audit-chain-break-runbook.md),
section 3d). Upgrade with a short full outage instead (here the release is `kx`, so the
Deployment is `kx-keyorix-server`):

1. Take the backup above.
2. Stop every server pod:
   `kubectl scale deployment/kx-keyorix-server --replicas=0`, then
   `kubectl wait --for=delete pod -l app.kubernetes.io/instance=kx,app.kubernetes.io/component=server --timeout=5m`.
   Do not continue while any server pod of the old version exists.
3. Upgrade with your usual values: `helm upgrade kx <chart> -f <your values>`. No old
   pod is left, so every pod the rollout starts runs the new version.
4. Check: `keyorix-server admin verify-audit` (or `keyorix audit verify`) reports VALID.

A single-replica install (the default) renders `Recreate`, which already stops the old
pod before the new one starts; it needs only the backup. Other orchestrators: stop every
old server process first, then start the new ones.
