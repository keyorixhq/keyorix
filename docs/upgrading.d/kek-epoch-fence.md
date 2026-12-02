## A server on the pre-rotation KEK is refused at start

From this release the database records which KEK it is under (`system_metadata["kek.epoch"]`, a
fingerprint, not key material). `admin encryption rotate-kek` and `admin encryption migrate-provider`
move it once the new key files are committed. A server that starts with the key files and master
passphrase (or key provider) from before such a change now refuses to start instead of signing the
audit state under the old audit key, which left `audit verify` reading BROKEN on every replica (#4992).

Upgrading needs nothing: the first server start on the new binary records the KEK it holds. If you
run several replicas with their own key directories, start a replica that holds the current key set
first, or rotate the KEK only after every replica runs the new binary.

What you see on a missed replica: `refusing to start: this server's KEK is not the KEK the database
is under: the database's KEK epoch is "kep-...", this server's KEK epoch is "kep-..."`.

What to do: copy the current `dek.key`, `kek.salt` and `keyset.manifest.json` from the host that ran
the key change to that replica, set the current master passphrase (or key provider), and restart it.
