- **INV-CORE-last-used-stopped-timer-holds-nothing** After `lastUsedCoalescer.Stop`,
  a flush timer it armed keeps nothing of the coalescer reachable: every timer func
  holds only the coalescer's `lastUsedTimerRef`, which `Stop` clears. Why: the Go
  runtime keeps a stopped timer, func and all, in its per-P heap until it is reaped
  (at once only at the head or tail of the heap, else at its original deadline,
  `lastUsedFlushInterval` after arming). A func bound to the coalescer pinned its write
  hooks, the core, its storage and the `*gorm.DB` for up to 30 s after Stop, which test
  guards that check a stopped world is collected (`TestFailOpenWorldsCloseTheirDatabases`,
  `scripts/fuzzing/sdkdiff` `TestSequenceWorldsAreReleased`) would see as a leak.
  Guard: `TestLastUsedCoalescer_StoppedTimerHoldsNothing` (keeps the stopped
  `*time.Timer` alive as the runtime heap does and asserts the write hook's closure is
  collected; red before the fix). **Not covered**: when the runtime actually reaps a
  stopped timer, and timers outside the coalescer that hold a world (chi's request
  timer, see the sdkdiff guard).
