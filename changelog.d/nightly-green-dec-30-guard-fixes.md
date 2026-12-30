### Internal

- The audit restart guard (`TestAuditRestartUnfinished_CoreSinksRefuseFirst`) now places a storage call inside a locally bound closure at the closure's first call. `PurgeAuditLogs` declares its transaction body above the retry loop that refuses first, so the scheduled run on main had flagged a call that runs after the refusal. The docs path checks now accept a glob segment in front of a `<placeholder>`, such as the `changelog.d/` fragment that cites the fragment directories by pattern. Both made the scheduled full CI run on main fail on 30 December (issue #5417).
- 38 guards that passed in enforce mode in the scheduled rollout run on main (30 December) now block on every pull request and merge-queue run: their report-only rollout rows are removed.
