- **INV-ADMISSION-accounting-returns-to-zero** Whatever happens to admitted and waiting
  requests (cancelled or timed out while queued, a handler that panics, a release called
  twice, a client that disconnects while queued), once they are all done every slot and
  export slot is free, the wait count is zero, the in-flight and waiting gauges are back to
  their base and no more than max_in_flight (export: the export sub-limit) ever ran at once.
  Why: ADR-142: a leaked slot shrinks the replica's capacity for good and a negative wait
  count lets the queue grow past max_waiting. Guard:
  `internal/admission/limiter_adversarial_test.go` (`TestLimiter_RaceAccountingReturnsToZero`,
  `TestLimiter_CancelWhileQueuedTakesNoSlot`, run with `-race`),
  `server/middleware/admission_adversarial_test.go`
  (`TestAdmission_RaceWithPanicsAndDisconnectsLeavesNoSlot`,
  `TestAdmission_ClientDisconnectWhileQueued`). Not covered: the wait count may briefly read
  one above max_waiting inside `acquire` (the optimistic increment before the check); only
  its never going negative and its return to zero are pinned.
