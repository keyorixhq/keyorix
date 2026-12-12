### Security
- **A secret access schedule the server cannot evaluate now denies the read.** A stored row with a timezone that cannot be loaded, or with an `allowed_days` entry that is not an integer 1–7, used to be treated as "no restriction" (the day parse error was ignored). It now refuses with `ErrScheduleUnenforceable` (a 403, same as a read outside the window). The server binary embeds the zone database (`time/tzdata`), so a minimal image without `/usr/share/zoneinfo` still loads every valid zone. Guarded by `TestEnforceSchedule_TamperedRowIsRefused` and `TestCheckSecretAccessSchedule_TamperedRowIsRefused`.

### Testing
- **Secret expiry and access-schedule checks use the core clock.** `unexpiredSecret` and `checkSecretAccessScheduleWith` read `c.now()` instead of the wall clock, so the fake clock reaches them. `TestInjectedClockDecidesSecretExpiry` and `TestInjectedClockDecidesSecretSchedule` replace the two `TestSeamGap_*` tests and fail when either check reads the wall clock.

- **`Load` refuses an unsafe config file path.** `Load` already reads the file through the guarded open (`securefiles.SafeReadFile`); `TestLoadRefusesUnsafeConfigFile` pins it: a FIFO is refused without blocking and a symlinked config is refused.

### Fixed
- **A risk exception's `created_at` is stored in UTC.** On a host whose clock carries a non-UTC zone the SQLite text was written with the host offset, unlike every other timestamp column. The core clock is unchanged; the write converts. Guarded by `TestCreateRiskExceptionStoresCreatedAtAsUTC` (run in a `TZ=Asia/Tokyo` subprocess).

### Documentation
- **The startup-refusals pages say the relative-key-path refusal exits 78.** The server has exited 78 for a start from another directory than the config's since #5297, which the pages still listed under exit 1. Proven by `TestBootExitCodes_OperatorFixIs78` (case "started from another directory than the config's").
