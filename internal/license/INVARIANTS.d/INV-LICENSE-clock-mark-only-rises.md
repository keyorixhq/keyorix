- **INV-LICENSE-clock-mark-only-rises** `ClockMark.Observe` writes the stored mark only
  by compare-and-set and only to a higher value, so no replica, restart or set-back clock
  lowers it; a forward jump (more than 7 days past the mark at start, or the wall clock
  outrunning the monotonic clock by more than an hour while running) is recorded only after
  it held for 24 h; a storage fault keeps the last known mark in memory (none until one was
  read) and is logged; `Mark` never touches storage. The only way down is the offline,
  audited `keyorix-server admin license-clock-reset`. Why: #5820. Guard:
  `internal/license/clockmark_test.go:TestClockMark_ClockSetBackAfterRecordedMarkDegrades`,
  `TestClockMark_ForwardJumpNeedsADay`, `TestClockMark_TwoReplicasWithSkewDoNotFlap`,
  `TestClockMark_StorageFaults`, `TestClockMark_RestoredOlderMarkIsRaised`;
  `internal/license/clockmark_storage_test.go:TestClockMark_RealStorageTwoReplicas` (SQLite,
  and PostgreSQL with `KEYORIX_TEST_PG_DSN`). Does NOT protect against an actor who can write
  the database or set the host clock and restart (see docs/operator/licence-clock.md).
