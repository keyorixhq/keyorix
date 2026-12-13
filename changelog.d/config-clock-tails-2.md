### Added
- **A secret read refused because its stored schedule cannot be evaluated is now counted and logged.** New counter `keyorix_secret_schedule_unenforceable_total` and a log line (at most one a minute) naming the secret node id and the cause (unknown time zone, malformed `allowed_days`, hours outside what the API accepts). The response is unchanged. Before, an operator saw a 403 identical to a closed window and nothing on the server. Guarded by `TestUnenforceableScheduleIsCountedAndLogged`.
- **A refused PostgreSQL connection (SQLSTATE 53300) on the native read pool is now counted and logged.** The pgxpool the hot read statements run on opens its connections outside the `database/sql` connector, so those refusals were missing from `keyorix_db_pool_too_many_clients_total` and from the log. They now use the same counter and message. Guarded by `TestNativeReadPool_CountsAndLogsTooManyClients` (needs `KEYORIX_TEST_PG_DSN`).

### Security
- **A stored secret schedule with out-of-range hours is refused on read.** `start_hour` outside 0–23, `end_hour` outside 1–24, or `end_hour` not after `start_hour` (a row written around `SetSecretSchedule`, for example `start_hour = -1`) used to read as an all-day grant. It now fails closed as `ErrScheduleUnenforceable`. Guarded by `TestEnforceSchedule_HourOutOfRangeIsRefused`; a non-integer hour was already refused by the loader and is pinned by `TestCheckSecretAccessSchedule_NonIntegerHourIsRefused`.

### Fixed
- **A risk exception's `approved_at` and `revoked_at` are stored in UTC,** like `created_at` and `expires_at`. Guarded by `TestApproveRiskExceptionStampsApprovedAtInUTC` and `TestRevokeRiskExceptionStampsRevokedAtInUTC` (clock in Pacific/Auckland).
