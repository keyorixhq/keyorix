## `admin restore --force` refuses while a server or key operation holds `dek.lock`

`keyorix-server admin restore` now takes the key-directory lock (`dek.lock`) after the database
lock and holds it until its journal is written, so that `admin init`, `encryption init` and
`auth-encryption enable` cannot create a DEK or salt beside the key set it installs. `--force`
still goes past a held database lock, but never past this one: a restore run with `--force`
next to a live server, a rotation or another key command on the same key directory now stops
with `refusing to restore: another process already holds the DEK lock` and changes nothing.

Stop the server (or let the key operation finish) and run the restore again. With encryption
disabled or `storage.encryption.key_dir_lock: database` no key-directory lock is taken.

A refused restore leaves an empty `dek.lock` in the key directory (and the key directory itself
if the restore created it), as every other key command does. It is safe to leave in place.
