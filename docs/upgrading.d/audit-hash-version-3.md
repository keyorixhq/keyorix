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
