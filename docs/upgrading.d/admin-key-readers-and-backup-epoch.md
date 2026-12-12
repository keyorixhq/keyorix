## Admin commands: no key generation by readers, backup refuses a newer schema, core dumps off

**What changes.**

- **Commands that only read the keys no longer generate missing ones.** On an empty or partial key
  directory, `admin backup`, `admin audit export-checkpoint-key` (and `accept-loss`, `repair-row`),
  `admin encryption status`, `validate`, `rotate --dry-run`, `key-secret export`,
  `auth-encryption status`, `auth-encryption validate` and the TLS
  step-up used to write a new salt, DEK or wrapped KEK. Now they fail, name each missing file and
  point at `admin encryption init`. A script that relied on one of them to create keys must call
  `admin encryption init` instead.
- **`admin backup` refuses a database a newer binary migrated.** When the recorded
  `schema_epoch` is above the binary's, the archive would lack every table the newer release added.
  The backup now fails before it writes anything. Run it with the binary that migrated the database.
  Released binaries up to v0.97.0 do not have this check, and nothing in the database can add it to
  them. Never back up with an older binary than the one that last ran `admin migrate` or started the
  server.
- **A committed `admin encryption rotate` shreds `<dek_path>.migrate-backup.*`.** These are the
  previous DEK wrapped under an older KEK or provider. Boot recovery of a rotation that committed
  also shreds them. Until a DEK rotation, `migrate-provider cleanup` is still the way to remove them.
- **Every `admin` command runs with core dumps disabled**, as the server does: RLIMIT_CORE=0, and
  non-dumpable on Linux, so a debugger without CAP_SYS_PTRACE cannot attach. A failure to apply this
  stops the command with exit status 1.
