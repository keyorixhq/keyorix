## `admin restore` refuses a SQLite database path containing `?`

`keyorix-server admin restore` now stops before changing anything when `storage.database.path`
contains a `?`. The server opens only the part before the `?` (the rest is read as connection
parameters), and such a restore never completed: it failed part way, possibly after writing into
the live database.

To restore, set `storage.database.path` to the database file's own path, the part before the `?`
(if the file's real name contains a `?`, move or rename it first), and run the restore again.
