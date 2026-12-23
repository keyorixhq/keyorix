## A read-only SQLite data directory exits 78

A server whose SQLite data directory (the directory of `storage.database.path`) it cannot write
now exits with status **78** (operator action required). It exited **1** before, with only
`attempt to write a readonly database (1544)`. The log line now names the directory and the fix:

    failed to initialize core service: failed to initialize storage: failed to connect to database: attempt to write a readonly database (1544): the SQLite data directory <datadir> cannot be written by the server; make it (and the database file in it) writable by the user that runs keyorix-server, or check for a full or read-only mount

and it is followed by the usual last line on stderr:

    keyorix-server: exit 78 (operator action required): the configuration or key material was refused; read the error above, fix it, then start the service again. Restarting without a fix will fail the same way.

What changes for you:

- The shipped systemd unit (`deploy/edge/keyorix-server.service`, `RestartPreventExitStatus=78`)
  stops after this refusal instead of retrying it every `RestartSec=30`. Retrying never helped:
  the directory has to be made writable first (`chown`/`chmod`, a read-write mount, free disk space).
- A script or supervisor rule that tests for exit status 1 to detect this failure must test for 78
  instead. Matching the log text `cannot be written by the server` works.

Nothing changes on PostgreSQL. See [startup-refusals.md](../operator/startup-refusals.md).
