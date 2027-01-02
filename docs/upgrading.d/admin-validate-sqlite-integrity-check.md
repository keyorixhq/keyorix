## `admin validate` checks the SQLite file's structure

On SQLite, `keyorix-server admin validate` now also runs `PRAGMA integrity_check` over the
database file, read-only, after reading the file from start to end. Before, it only checked that
the file could be reached, and it passed a file with damaged pages.

What changes for you:

- A damaged file now makes `admin validate` exit 1 with SQLite's first lines and what to do: stop
  writing to the database, keep a copy of the file with its `-wal` and `-shm`, restore from a
  backup. Do not run `VACUUM` or `REINDEX` first.
- It takes longer on a large database: reading the file is sequential (about 2 s for 1 GB on an
  SSD), the check after it took about 1 s for a 114 MB file and 15 s for a 966 MB file in our
  measurements. Without the read first, the same check did slow random reads: 52 to 62 s for the
  114 MB file on a 7200 rpm disk.
- `admin validate --integrity-only` runs just this check without the admin lock, so it can run
  while the server is running. On a busy server, a long check keeps the WAL from being reset until
  it ends; run it at a quiet time on a large database.
- PostgreSQL is not checked (`NOT CHECKED`).

The check finds damage to the file's structure (pages, indexes that disagree with their tables, the
free-page list). It does not find every changed byte inside a stored value.
