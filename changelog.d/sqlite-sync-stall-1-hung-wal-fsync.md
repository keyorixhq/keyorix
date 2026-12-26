### Security

- SQLite `audit_durability: standard`: an fsync of the `-wal` file that has not returned
  within three `audit_sync_interval`s now counts as a stall. The server logs one `ERROR`,
  counts it in the new `keyorix_audit_wal_sync_stalls_total` (and in
  `keyorix_audit_wal_sync_failures_total`), and fails closed to strict until restart. Before
  this, a hung disk counted no failure and never failed closed, read audits kept committing
  without a durable trail, and `GET /api/v1/system/info` and shutdown waited for the disk.
  Now status answers while an fsync hangs (`security.audit_sync` gains `stalls_total` and
  `stalled_since`), and shutdown returns an error instead of waiting. See the upgrade note
  "A hung SQLite `-wal` fsync fails audit closed to strict".
- `scripts/powercut` gains a `standard` mode (`-durability standard -event secret.read
  -sync-interval`, `run-dmflakey.sh --standard`). Its verify step accepts only a lost tail
  of read audits acknowledged within the interval + 100ms before the cut.
