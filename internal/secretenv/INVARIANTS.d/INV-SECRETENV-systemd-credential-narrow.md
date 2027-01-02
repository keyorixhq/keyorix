- **INV-SECRETENV-systemd-credential-narrow** `IsSystemdCredential` (and through it
  `CheckInfoAt`, `CheckPermissionsNamed`, `LookupChecked`, `--passphrase-file`, the file KEK
  provider and the Shamir share files) accepts a group-readable key file only when the file is
  owned by root, has no setuid/setgid/sticky bit, no group write or execute bit and no bit for
  others; its cleaned absolute path is directly inside the absolute `$CREDENTIALS_DIRECTORY`;
  that directory, judged on its own descriptor, is owned by root with no group or other write
  bit; and the directory's entry (not followed) is the opened file (same device and inode).
  Why: systemd hands a `User=` service its credential as root-owned 0440 via an ACL, and the
  shipped unit never started (EDGE-BOOT-FIX-1); the exception must not widen to any other
  group-readable file. Guard: `TestIsSystemdCredential`, `TestReadPassphraseFile_SystemdCredential`,
  `TestSystemdCredential_OtherKeyMaterialReaders`, `TestSystemdUnit_CredentialAsSystemdHandsItOver`.
