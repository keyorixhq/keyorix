### Testing

- **The SQLite WAL sync loss-bound test no longer depends on the host scheduler.** `TestSQLiteWALSync_PowerCutUnderSustainedLoadLosesAtMostOneInterval` drives the sync task by hand on a logical clock and asserts the bound with no slack, instead of comparing wall-clock times that failed on a CPU-starved CI host (#6291). The end-to-end load assertion on the real ticker is gone; a sync goroutine the scheduler delays is now a declared Not-covered gap in the invariant ledger.
