- **INV-ENCRYPTION-keymanager-readers-skip-rotation-io** The key-manager getters (`GetDEK`,
  `GetKeyVersion`, `GetEvidenceSignKey`, `GetAuditCheckpointKey`, `GetBackupManifestKey`) never
  wait on the disk I/O of a KEK rotation (`RotateKEKPassphraseWithPrepare`) or a DEK re-wrap
  (`RewrapDEKWithPrepare`). Both hold `rotateMu` and the DEK flock for their whole run, never
  `mu` across a key-file write, rename or directory fsync; they build the next `keyState` in
  locals and publish it with one `state.Store` after the files are durable, and the getters take
  `mu.RLock` only around one `state.Load` and the copy. So a reader sees the whole old generation
  until the rotation is durable and the whole new one after, never a mix. A rotation that fails
  at any of its I/O seams publishes nothing and wipes nothing: the getters keep returning the old
  keys byte for byte, and `rotateMu` and the flock are released (the superseded KEK-derived keys
  are wiped under `mu.Lock` only after a successful publish). Lock order, the only nesting:
  `rotateMu → flock`, `rotateMu → mu`, `mu → flock` (`keymanager_state.go`). The key manager
  has no database code; SQLite and Postgres differ only in the caller's `prepare` step. Why:
  #4376 (a rotation holding `mu` across an fsync stalled every encrypt for the fsync's latency).
  Guard: `keymanager_slow_disk_sync_test.go` (`TestSlowDiskSync_ReadersNotBlockedAcrossKEKSync`,
  `TestSlowDiskSync_ReadersNotBlockedAcrossRewrapSync`), `keymanager_state_test.go`
  (`TestKeyState_ReadersRacingKEKRotationSeeWholeGenerations`,
  `TestKeyState_ConcurrentKEKRotationsSerialise`, `TestKeyState_ReadersRacingRewrapSeeUnchangedKeys`),
  `keymanager_kek_lock_split_test.go` (`TestKEKLockSplit_FailedKEKRotationMidway_ReadersKeepOldKeysUnblocked`,
  `TestKEKLockSplit_FailedRewrapMidway_ReadersKeepOldKeysUnblocked`). **Not covered**:
  `RotateDEKWithSweep`, which holds `mu` (and `Service.mu`) across its sweep by decision
  (INV-ENCRYPTION-dek-sweep-holds-service-write-lock); `Initialize` and `Wipe`, which hold
  `rotateMu` and `mu`; the Service layer above (INV-ENCRYPTION-service-readers-skip-kek-rotation-io).
  After a failure past the DEK rename (`kek:syncdir-dek`, `rewrap:syncdir`) the in-memory keys
  stay old while `dek.key` on disk is the new wrapping, and an in-process retry is refused as a
  stale snapshot; recovery from that state is the crash-consistency invariants' job.
<!-- section: First-boot / cross-process coordination -->
