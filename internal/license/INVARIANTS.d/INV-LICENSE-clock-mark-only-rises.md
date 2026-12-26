- **INV-LICENSE-clock-mark-only-rises** `ClockMark.Observe` writes the stored mark only
  by compare-and-set and only to a higher value, so no replica, restart or set-back clock
  lowers it; the mark also advances by the monotonic time the process ran since it last
  learned the mark, whatever the wall clock says, so a set-back clock held below the mark
  or a restart loop cannot freeze it (the credit is recorded `ClockMarkFirstRecord` after start, every
  `ClockMarkInterval` and on a graceful stop, so a killed process loses at most one interval of
  it); a forward jump (more than `ClockMarkMaxStartStep`, one hour, past the mark at start, or the wall clock
  outrunning the monotonic clock by more than an hour while running) is recorded only after
  it held for `ClockMarkStartConfirm` (1 h, a step at start, and the first record when no mark
  exists yet, LICENSE-CLOCK-FIX-1 F2) or `ClockMarkJumpConfirm` (24 h, a
  jump while running), so daily restarts cannot make the mark lose every downtime; a storage fault keeps the last known mark in memory (none until one was
  read) and is logged; `Mark` never touches storage or waits for an `Observe` in progress. The only way down is the offline,
  audited `keyorix-server admin license-clock-reset`. Why: #5820. Guard:
  `internal/license/clockmark_test.go:TestClockMark_ClockSetBackAfterRecordedMarkDegrades`,
  `TestClockMark_ForwardJumpNeedsADay`, `TestClockMark_TwoReplicasWithSkewDoNotFlap`,
  `TestClockMark_StorageFaults`, `TestClockMark_RestoredOlderMarkIsRaised`,
  `TestClockMark_HeldSetBackClockDegrades`, `TestClockMark_MarkDoesNotWaitForStorage`,
  `TestClockMark_KilledRestartLoopStillAdvances`, `TestClockMark_FastKillLoopStillAdvances`,
  `TestClockMark_FastBootClockLeavesNoTrace` (#5970, #5971),
  `TestClockMark_StartRecordsAndAdvancesOnlyForward`,
  `clockmark_firstrecord_test.go:TestClockMark_FirstStartWrongClockIsNotRecorded` (F2),
  `clockmark_dailyrestart_test.go:TestClockMark_DailyRestartsDoNotBuildLag`;
  `server/scheduler_license_clock_stop_test.go:TestStartLicenseClockScheduler_RecordsOnStop`;
  `internal/license/clockmark_storage_test.go:TestClockMark_RealStorageTwoReplicas` (SQLite,
  and PostgreSQL with `KEYORIX_TEST_PG_DSN`). Does NOT protect against an actor who can write
  the database, or one who kills the server within `ClockMarkFirstRecord` of every start,
  or a server that never runs `ClockMarkStartConfirm` while down more than an hour between
  starts (it loses each downtime; see docs/operator/licence-clock.md).
