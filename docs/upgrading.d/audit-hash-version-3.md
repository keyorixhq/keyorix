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
- **Helm HA installs (`server.replicas` above 1) do not stop old replicas on their own.**
  The chart renders a `RollingUpdate` strategy (`maxSurge: 1`, `maxUnavailable: 1`) for
  more than one replica, and there is no pre-upgrade hook, so a plain `helm upgrade`
  starts the epoch-15 pod while v0.97.0 pods still serve and append rows without
  `hash_version`. That breaks the audit chain permanently: no seal, repair or migrate
  path repairs it in place. Use one of these two procedures from v0.97.0:
  1. Scale down, upgrade, scale up:
     `kubectl scale deployment/<release>-keyorix-server --replicas=0`, wait until no server
     pod is left, `helm upgrade <release> <chart> --reuse-values --version <new>`, wait for
     the first new pod to be Ready, then
     `kubectl scale deployment/<release>-keyorix-server --replicas=<n>` (or
     `helm upgrade ... --set server.replicas=<n>`).
  2. Or run the upgrade with `--set server.replicas=1`, which renders `Recreate` (the old
     pod stops before the new one starts), wait for Ready, then run a second
     `helm upgrade ... --set server.replicas=<n>`.

  Finish with `keyorix-server admin verify-audit`; it must print `Verdict: VALID`.
- **There is no rollback to v0.97.0 after the upgrade.** v0.97.0 is epoch 10; this release
  sets the schema epoch and its compatibility floor to 15 and v0.97.0 refuses to start
  against it. The only way back is restoring a backup taken before the upgrade, so take
  one first. The `hash_version` column is not removed on the way back.
- Rows written before the upgrade keep `hash_version` NULL and verify as before.
  Their `machine_identity_id` is still recoverable but not tamper-evident; rows written
  after the upgrade hash it.
- `keyorix-auditverify` from this release verifies databases and archives from earlier
  releases (the missing column reads as NULL). An older `keyorix-auditverify` reports a
  database holding version 3 rows as BROKEN; upgrade the verifier together with the
  server.
