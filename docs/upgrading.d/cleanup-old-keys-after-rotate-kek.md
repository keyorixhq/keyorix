## Leftover key copies after `rotate-kek`: `admin encryption cleanup-old-keys`

Nothing changes on upgrade, and no setting is needed. After `admin encryption rotate-kek` (on this or
an earlier release), copies of the wrapped DEK from before it may still sit beside the live key files
(`*.migrate-backup.*`, `*.backup.*`, `*.pre-restore-*`, `dek.key.unbound-pending-*`). Those that hold
the current DEK still open with the old passphrase. The new command removes them. With the server
stopped and started at least once on the rotated key set, run

```
keyorix-server admin encryption cleanup-old-keys --old-passphrase-file <file with the old passphrase>
```

to list the copies and see which ones the old passphrase opens. Then run it again with `--confirm`. It
shreds only the copies shown to hold the current DEK (they open with the old passphrase given, or with
the current key set). Without the old passphrase most copies cannot be shown to hold it and are kept.

A copy that holds another DEK is kept and marked `KEPT`, and so is a copy that does not open at all.
This covers a superseded DEK after `admin encryption rotate`, the DEK of the database that a restore
over existing data replaced, and a moved-aside pending DEK. A salt copy is kept
while such a copy is kept. Delete those yourself once nothing needs them, as in cut-off step 3 of
[the key rotation runbook](../operator/key-rotation-runbook.md).

Backup archives and previous SQLite databases are only listed, never touched. Each run is recorded in
the audit chain before anything is removed.
