## `admin backup` no longer archives Shamir share files

**What changes.** With `storage.encryption.key_provider.type: shamir` (on the primary provider or
a fallback), `admin backup` leaves every `shamir_share_files` file out of the archive. Until now
the archive carried all of them, so a stolen archive alone rebuilt the KEK and every secret value.
Now an archive holds the database, the wrapped DEK and, for other providers, their wrapped key
files, but no share: the KEK opens only with shares from their holders. Shares supplied through
`shamir_share_env` were never archived. Installs using any other key provider are not affected.

**What restore needs.** `admin restore` no longer installs shares. Before it takes a lock or
writes anything, it checks that every configured share file exists and is not empty on the target
host, and otherwise refuses:

```
admin restore: 3 of the 3 Shamir share file(s) this config names (storage.encryption.key_provider
shamir_share_files) are missing or empty on this host: /etc/keyorix/share-1.hex, ... Backup
archives do not carry the shares, so the restored keys open only with shares already in place
(nothing was changed). Have the share holders put each share at its configured path, then run
the restore again
```

Put each share at its configured path (mode 0600, owned by the server's user) and run the restore
again. The share holders keep the shares, and their own copies of them, apart from the backups.

**Older archives.** An archive taken before this change still restores: its share entries are
skipped (restore prints `not installing the archived Shamir share file <path>` for each) and the
shares on the target are used. An entry is recognised as a share by its path in the config, or by
its content matching a share in place on the target, so the holders may keep the shares at other
paths than the old host did; a share re-split since the backup is not recognised, and restore
then refuses the archive's key-file set. **Those archives contain the share files**: anyone holding one of
them can rebuild the KEK without the share holders, whenever the config named at least the
threshold number of share files. Treat every such archive as key material:
keep it where you keep the KEK itself, or take a new backup and destroy the old ones once the
new one has been test-restored.
