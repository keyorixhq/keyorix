## SQLite now checks the DEK at start, and the schema epoch is unchanged

**New refusal on SQLite.** A populated SQLite database now records which DEK encrypts it (the
`dek.epoch` row in `system_metadata`, the same fingerprint PostgreSQL has had since v0.97.0), and the
server compares it at every start. Starting with a `dek.key` that is not the database's DEK is refused:

```
this server's DEK is not the DEK the database is encrypted under: the database's DEK epoch is "<fingerprint>", this server's DEK fingerprint is "<fingerprint>". The DEK was rotated on another host (or this host has another installation's key files): copy the current key files (dek.key, kek.salt) from the host that rotated before starting this server. ...
```

Before, such a server started and wrote rows under a second DEK. What to do: put the key files that
belong to this database back (the ones from the backup taken with it), then start. Do not delete
the `dek.epoch` row to get past it.

**First start after the upgrade.** An existing SQLite database has no epoch row. The first start
writes it, and only after the DEK has decrypted the newest secret version, so an install with the
right key files needs no action. `dek.key` and the other key files keep their format. A SQLite
`admin encryption rotate` keeps the epoch in step in the same transaction as the re-encryption.

**Schema epoch.** The schema epoch is still 10 and the compatibility floor still 3, as in v0.97.0,
so the start-up schema check (`database declares a minimum compatible schema epoch of ...`) will
not refuse a v0.97.0 binary on a database the newer one migrated. Roll back by restoring the
pre-upgrade backup with the v0.97.0 binary (`docs/UPGRADING.md` §1a step 6), as for any upgrade.
