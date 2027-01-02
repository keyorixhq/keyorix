- **INV-CORE-audit-witness-compared-at-start** A SQLite server with audit checkpoints enabled
  compares the database with its host witness file before it serves requests, with the same
  comparison the checkpoint write makes (`auditWitnessAboveDatabase`, run against the latest
  checkpoint by `CheckAuditWitnessAtStart`, called from `wireAuditHighWaterWitness`). A database
  behind the witness (fewer certified events, the same height with another head, fewer accepted
  losses) records the checkpoint write's outcome at start: a sticky verification failure with
  source `witness`, its `system.audit_chain_verification_failed` event, the failure gauge at 1,
  status BROKEN, the witness left in place and no checkpoint written. Requests are served as
  before. The comparison reads the witness, the seal record, the latest checkpoint and the one
  audit row the witness names: no walk of the chain. Why: committed transactions that SQLite
  drops when it cannot replay a damaged write-ahead log, like an older copy of the file put
  back, went unreported until the next checkpoint write, a schedule interval after the start.
  Guard: `server/wire_audit_witness_start_test.go:TestWireAuditHighWaterWitness_DatabaseBehindWitnessReadsBrokenAtStart`
  (red before the wiring), `internal/core/audit_witness_start_test.go` (outcome, the cases
  that record nothing, `TestAuditWitnessAtStart_ReadsByKeyOnly` for the cost). Not covered:
  changes committed after the last checkpoint (no witness certifies them), a witness rolled
  back with the database, PostgreSQL (no host witness), and a seal record that fails its own
  verification (the start compares nothing; that failure covers the trail).
