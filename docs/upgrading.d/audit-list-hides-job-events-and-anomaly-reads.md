## The audit list hides scheduler heartbeats, and two anomaly rules count only reads

**Audit list.** `GET /api/v1/audit/logs` no longer returns the scheduler's `admin_job.*` "job ran"
events of actor `system` (one every 15 seconds on a demo config), and `total` matches the filtered
list. Pass `include_system_jobs=true` to list them; the Audit page has a "Show system job events"
checkbox for the same. An `action` filter on an `admin_job.*` event or a `request_id` filter lists
the matching row without the parameter. Export, `audit verify` and the chain head still cover every
row, so a script that counted rows from the list endpoint will now see fewer, and a script that
needs the heartbeats must add the parameter.

**Anomaly detection.** `frequency_spike` and `cumulative_rate` count only `read` actions of a
secret, with the same thresholds (more than 10 reads in 1 hour, more than 20 in 24 hours), and their
learned baseline (`baseline ~X` in the alert) counts only reads too. Before, they counted the
whole access log (create, update, rotate, delete, versions list, metadata read) while the alert
said "reads". Expect fewer alerts on secrets that are edited often, and some that fired on
mutations to stop. On SQLite, `cumulative_rate` no longer counts the last hour twice. Open alerts
and the stored history are not changed.
