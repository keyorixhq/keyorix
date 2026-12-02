- **INV-CORE-cumulative-rate-counts-each-read-once** `cumulative_rate` counts every value
  read of the last 24h exactly once, whether or not the store's 30-day baseline query
  already returned the live detection window: live-window reads are added to the
  baseline's 24h slice only when no row with the same identity (primary key, or the row's
  fields when the key is unset) is already there. Why: #4941, on LocalStorage (SQLite and
  Postgres) the live hour was counted twice, so 11 reads of a history-less secret raised
  the alert meant for more than 20.
  Guard: `anomaly_cumulative_dedup_test.go` `TestCumulativeRate_LiveWindowCountedOnce_SQLite`,
  `TestCumulativeRate_LiveWindowCountedOnce_Postgres` (pg-gated), and
  `TestCumulativeRate_BaselineWithoutLiveWindow` (a store whose baseline omits the live
  window still counts it); `anomaly_access_log_identity_test.go` `TestIdentityOf_RowsWithoutID`.
  **Not covered**: a store that returns the same row with two different primary keys.
