## Three start-up refusals now exit 78 instead of 1

`keyorix-server` exits with status 78 (`EX_CONFIG`, an operator must fix it) for a
`KEYORIX_BOOTSTRAP_TOKEN` shorter than 32 characters, a PostgreSQL `session_replication_role` other
than `origin`, and two live projects whose names fold to the same value (`cannot backfill
projects.name_folded`). The messages are unchanged. `keyorix-server admin migrate` and the other
admin commands that open the database also exit 78 for the `session_replication_role` refusal; every
other admin failure still exits 1.

What to do:

- The shipped systemd unit has `RestartPreventExitStatus=78`, so it now stops instead of restarting
  every 30 seconds. If you wrote your own unit, add that line, and make sure your monitoring
  alerts on a stopped unit rather than on restarts.
- A wrapper script or init job that tests for exit status 1 from `keyorix-server` or `admin
  migrate` must also accept 78.
- Kubernetes and Compose restart policies are unchanged: the container still exits and is
  restarted by its policy, with status 78 in the container status.

The full status table and each refusal's fix are in `docs/operator/startup-refusals.md`.
