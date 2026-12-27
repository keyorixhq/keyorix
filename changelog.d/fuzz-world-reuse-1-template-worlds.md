### Testing

- `FuzzClockJumpNeverAuthorizesExpired`, `FuzzScheduleInterleavings` and `FuzzADRTemporalSequence` restore a per-worker template image (new database, core, router and clock per input) instead of rebuilding their world for every input; an equivalence gate compares each against a fresh build, forward and reversed, and fails on a planted leak.
