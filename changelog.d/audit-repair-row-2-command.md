### Added
- **`keyorix-server admin audit repair-row`: continue the audit chain after a proven modified row
  (#4824).** An audit row changed after it was written (an `UPDATE` of `audit_events`, or a rewrite
  with a recomputed hash) left the chain `BROKEN` and refused every checkpoint. The new offline
  command puts the original bytes back from `--original`: an `admin backup` archive, a SQLite file
  copy, a plain `pg_dump` or a JSON row export. The copy's row must recompute to the hash a signed
  artifact (checkpoint, high-water mark, verification state, retention anchor, host witness or an
  earlier seal) certified, and the plan names that artifact. Only the columns that hash covers are
  written back: `machine_identity_id` and `request_id` keep their current values, and the plan names
  a `machine_identity_id` the copy holds differently. The modified bytes are kept in the
  signed repair record and checkpoints resume. The chain then reads `REPAIRED` (`verify-audit` exit
  5), never `VALID`. It runs with every server stopped, under the exclusive lock (`--force` is
  refused), with the master passphrase and the local recovery key (`--recovery-key -`, stdin), and
  with two different names, `--operator` and `--approver`. It refuses, writing nothing: a row no
  artifact certifies; a copy that is not the original; a `system.audit_*` control event; a row
  inside or on the edge of an earlier seal; a row already repaired; and a walk that still breaks
  with the named rows replaced by their originals. Nothing is written without `--confirm`. A run
  that stops part way reads `BROKEN` until `--resume-seal <digest>` completes it. No HTTP, gRPC or
  web route reaches it. Drill: `scripts/drills/repair-row.sh`.

### Changed
- `admin audit accept-loss` now points at `admin audit repair-row` when it refuses a modified row,
  and refuses to complete an unfinished repair record (`repair-row --resume-seal` completes it).
