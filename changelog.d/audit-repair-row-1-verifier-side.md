### Added
- **Audit verifiers know a repaired row: verdict `REPAIRED` (exit 5), status `repaired`.** A seal
  record of kind `repair` (`audit_seals`, v 2) keeps the bytes of an audit row that was modified
  after it was written and restored to the hash a signed pin certified; its in-chain event is
  `system.audit_row_repaired`. `keyorix-server admin verify-audit` reads such a chain `REPAIRED`
  (exit 5; ranked VALID < REPAIRED < SEALED < INDETERMINATE < BROKEN, so a chain with an accepted
  loss as well reads `SEALED` and lists both) and lists each repair with its rows (`--json`:
  `seal.seals[].kind`, `seal.seals[].rows[]`). The server reports status `repaired` on
  `GET /audit/verify`, gRPC and the compliance posture (`chain_verified: false`), `keyorix audit
  verify` exits 5, and `keyorix_audit_verify_seal_records{kind}` counts the records. A deleted,
  altered or replayed repair record, a removed event and a repaired row changed again read
  `BROKEN`; a verifier older than this release reads a repaired chain `BROKEN`, never `VALID`.
  The command that writes a repair (`admin audit repair-row`, ADR draft
  `docs/adr-draft-audit-modified-row-repair.md`) is not shipped yet: a modified row still stays
  broken (#4824).
