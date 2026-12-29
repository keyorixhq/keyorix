- **INV-CORE-audit-witness-follows-key-change** Every write of the audit high-water mark is
  mirrored into the host's witness file (SQLite: `.audit-highwater-witness` beside the database)
  through `settleAuditHighWater`, the mark a key change re-signs under the new checkpoint key
  included (`resignCarriedHighWater`, run by `rotate-kek` and `migrate-provider`, which set the
  witness path in `internal/encryptionops/audit_transition.go`). So `verify-audit` with the new
  key alone authenticates the witness straight after the key change, and a witness altered
  afterwards still reads INDETERMINATE. The mirror keeps `auditWitnessAboveDatabase`'s refusal:
  a witness that certifies more than the database is left in place. Why: before
  KEYS-ROTATE-REAL-BOOT-1 (#6114) the key change compare-and-set the mark without mirroring it,
  the witness kept the old key version, and `verify-audit --checkpoint-key-file <new key>` read
  INDETERMINATE although the key-rotation runbook says VALID. Guard:
  `internal/encryptionops/kek_rotate_witness_test.go:TestRotateKEK_HostWitnessVerifiesUnderNewKeyAlone`
  (red before the fix). The witness write is best effort after the commit, as for every
  checkpoint, so a lost write is retried: `MirrorAuditWitnessAfterKeyChange`
  (`audit_key_transition_witness.go`), run by the command after the completion and by the server
  at every start once the witness path is wired (`server/wire_audit.go`), mirrors the mark again
  while the witness claims the latest transition's old key version (same refusal of a witness
  above the database); the command prints a WARNING if the witness still claims the old key.
  Guard: `internal/encryptionops/kek_rotate_witness_resume_test.go:TestRotateKEK_LostWitnessWriteIsMirroredAtNextStart`
  (AUDIT-KEK-WITNESS-1). Not covered: a witness under a key older than the latest transition's
  old key (two rotations with the witness lost both times) is left to the next checkpoint that
  advances the mark.
