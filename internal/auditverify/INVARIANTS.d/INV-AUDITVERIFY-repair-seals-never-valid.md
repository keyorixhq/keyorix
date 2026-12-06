- **INV-AUDITVERIFY-repair-seals-never-valid** A repair record in `audit_seals` (v 2, kind
  `repair`, written by `internal/core/audit_seal_repair.go`) is parsed by the same rules as
  `internal/core.auditRepairShapeValid`: at least one row in strictly ascending id order, a
  certified hash and an original-source digest per row, recorded modified bytes whose SHA-256 is
  the recorded digest and which name the same id, two different people, nothing of a loss. Any
  other version, a v 1 record with repair fields, or a v 2 record of another shape is malformed
  and reads BROKEN, so a reader that predates a version never reads VALID. Each repair record
  needs its own `system.audit_row_repaired` event and each such event a repair record (an event of
  one kind naming a record of the other reads BROKEN). Every repaired row must still carry its
  certified hash (gone only inside a later accepted loss or below an authenticated retention
  anchor). An intact repair is REPAIRED (exit 5), ranked VALID < REPAIRED < SEALED <
  INDETERMINATE < BROKEN, never VALID; with an accepted loss as well it is SEALED and lists both.
  Why: ADR draft docs/adr-draft-audit-modified-row-repair.md §5.3-5.4 (#4824). Guard:
  `TestDifferential_RepairSeal`, `TestRepairRow_*` (repair_differential_test.go, SQLite and
  PostgreSQL), `TestVerdictOrder_RepairedBetweenValidAndSealed`,
  `TestParseSeals_RepairRecordShape`.
