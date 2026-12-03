## admin restore refuses a v1 backup archive unless --accept-unsigned-v1 is given

From v0.98.0, `admin restore` refuses an archive in the retired v1 format (physical,
SQLite-only, written by `admin backup` before 2026-09-28) and changes nothing. Up to v0.97.x
it read a v1 archive directly.

Why: restore chose its reader from the archive's own `format_version`, and a v1 archive
carries no manifest signature. A signed v2 archive whose database file was edited and then
relabelled `format_version: 1` skipped the signature check altogether and restored the
edited rows. Anyone who could change the archive file could do this; no passphrase or KEK
was needed (KFZ-2026-186).

Who is affected: only an operator who still restores a v1 archive, which in practice means
the first hop of the SQLite-era upgrade in section 3 ("Upgrading from v0.94.x or v0.93.x").
Restoring a v2 archive is unchanged.

What you see without the flag: `backup archive "<path>" is in the retired v1 format, which
carries no manifest signature ... Refusing to restore it.`

What to do: pass `--accept-unsigned-v1` only for a v1 archive whose whole path from the old
install to this host you trust, restore it into an intermediate SQLite database, and take a
v2 backup straight away. Restore prints a WARNING that the database file is not
authenticated. The first hop of section 3 becomes:

```sh
keyorix-server admin restore --config intermediate.yaml --input old-v1-backup.tar.gz --accept-unsigned-v1
keyorix-server admin backup  --config intermediate.yaml --output intermediate-v2.tar.gz
keyorix-server admin restore --config target.yaml --input intermediate-v2.tar.gz
```

When this note is folded, the section 3 command block and the section 4 bullet "v1 archives
still restore" change to match it.
