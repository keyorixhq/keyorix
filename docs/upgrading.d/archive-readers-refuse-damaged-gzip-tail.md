## `admin restore` and `bundle import` refuse an archive with a damaged gzip tail

The archive readers now read the gzip stream to its end after the last entry, so the gzip checksum
is verified. An archive with a flipped byte in tar padding or in the gzip trailer, a truncated
trailer, or bytes after the stream used to restore or verify, because every entry's own SHA-256
still matched. It is now refused, before anything is written:

- `keyorix-server admin restore` (archive format v1 and v2): `archive gzip checksum mismatch -- the
  archive is corrupted or has been tampered with`. The target is left untouched.
- `keyorix bundle verify` and `bundle import`: `bundle: archive is corrupted or has been tampered
  with after its last entry`. A refused `bundle import` leaves `--dest` untouched.

What to do: copy the archive again from its source and compare its checksum with the one recorded
when it was made. Do not "repair" the file. An old backup that now fails this way was already
damaged; use the next older backup that restores. Take a fresh backup with the new binary after the
upgrade (`docs/operator/restore-failure-modes.md` lists the integrity checks `admin restore` makes).
