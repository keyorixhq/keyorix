- **INV-ENCRYPTION-kek-change-never-forced-on-postgres** no KEK change (`admin encryption
  rotate-kek`, `admin encryption migrate-provider`, both through `PrepareKEKEpochChange`)
  runs on PostgreSQL without the exclusive server-presence lock: `--force` cannot drop it.
  The KEK epoch fences a running replica's new encryptions, but a replica still on the old
  key files keeps ticking audit verification and writes checkpoints under the old audit key,
  after which every replica on the new key reads the audit state as sticky BROKEN; the
  presence lock is what keeps every replica stopped. SQLite (one host, its own key-directory
  lock) is unaffected. Why: FABLE-INFOSEC-HA-1 F1, decision D1. Guard:
  `server/admin/rotate_kek_force_cross_replica_postgres_test.go:TestAdminEncryptionKEKChange_Postgres_ForceNextToLiveReplica_Refused`
  (pg-gated, a subtest per command; asserts the refusal and unchanged key files),
  `server/admin/rotate_kek_force_guard_test.go:TestRefuseForcedKEKChange_DecisionTable` (PostgreSQL
  only, SQLite unaffected) and
  `server/admin/rotate_force_guard_family_test.go:TestEveryKEKChangingAdminCommandRefusesForce`
  (every `server/admin` function that reaches `PrepareKEKEpochChange`, by name through
  `internal/encryption` and `internal/encryptionops`, calls `refuseForcedKEKChange` first).
  **Not covered**: a server whose presence lock was lost and that is still draining requests;
  `key_dir_lock: database` and a live `single_writer` holder already refused `--force` for
  every command.
<!-- section: First-boot / cross-process coordination -->
