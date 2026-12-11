### Security

- **A refused `admin restore` leaves an audit record (#5332).** A restore refused once its archive is opened (format, unreadable or unsafe entry, preflight, key unwrap, manifest signature, rotation protocol, rollback protection) appends `admin.restore_refused` with the reason class and the host name, never the error text, to the target's existing audit chain. A target without one (a fresh SQLite path, an empty PostgreSQL database) gets no database for it: the refusal is a single stderr line saying it is not in the audit chain. Refusals of the target itself still write nothing.
- **`admin restore` refuses an archive recording a newer DEK rotation protocol (#5295).** The archive's own `dek.rotation_protocol` is checked after the signature and before anything is staged; a newer or unparseable value is refused. A server start no longer overwrites a recorded protocol that is not an integer (SQLite cast it to 0); it refuses and keeps the value, on SQLite and PostgreSQL alike.
- **Staged archive entries are read only from inside the staging directory (#5333).** The loader and every restore reader of a staged entry resolve the manifest's name through `backupfmt.StagedPath`, which refuses absolute paths, `..` escapes and backslashes. Defence in depth behind the extraction's own tar-slip check.
- **`encryption auth-encryption rotate` and `migrate` refuse beside an interrupted restore (#5306).** They now stop with the journal's `admin restore --recover` message before the DEK crash recovery, which used to promote a `dek.key.pending` staged by the restore into the DEK.

### Fixed

- **The emergency SQL in the `--force` lock refusals lists only this database's server-presence lock (#5328).** It now matches `classid = 0`, `objsubid = 1` and the current database, so a two-int advisory key ending in 872342 or the same key in another database of the cluster is no longer listed as a holder to terminate.
