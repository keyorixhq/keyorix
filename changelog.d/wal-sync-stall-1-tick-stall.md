### Security

- SQLite `audit_durability: standard`: when the `-wal` sync task's tick is late or missing (for example a CPU-starved host) and a successful read audit committed on the `synchronous=NORMAL` connection has waited more than four `audit_sync_interval` periods, the next audit batches commit with a full disk sync (strict) instead, and the server logs one `SECURITY` line. Read audits return to the NORMAL connection, again with one `SECURITY` line, after the task completes a tick on time. No new configuration key.
