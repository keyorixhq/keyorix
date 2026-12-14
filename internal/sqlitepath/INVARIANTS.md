# internal/sqlitepath invariants

Read this before changing anything in `internal/sqlitepath`, or before adding a caller that
stats, opens, reads or copies the database file named by `storage.database.path`. That value
may carry a SQLite URI or DSN suffix (`file:/data/k.db?_pragma=...`); `DatabaseFile` names the
file the server actually opens.

Format: `INV-SQLITEPATH-NN <rule>. Why: <source>. Guard: <test> | UNGUARDED (#issue)`.

New invariants go in `INVARIANTS.d/INV-SQLITEPATH-<kebab-slug>.md` (one per file), not
appended here — see `docs/invariants-fragments.md`.
