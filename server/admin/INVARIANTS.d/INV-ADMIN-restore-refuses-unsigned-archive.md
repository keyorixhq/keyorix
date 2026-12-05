- **INV-ADMIN-restore-refuses-unsigned-archive** `admin restore` installs data only from an
  archive whose manifest signature it verifies: it chooses a reader from the archive's own
  `format_version`, and the only format it reads is v2 (`backupfmt`, signed). Version 1, which
  carries no signature, and any other value are refused before anything is written, and there is
  no flag that restores an unsigned archive. Why: a signed v2 archive whose database was edited
  and relabelled `format_version: 1` otherwise skipped the signature check and installed the
  edited rows, with no passphrase or KEK (KFZ-2026-186). Guard:
  `TestAdminRestore_RelabelledV1Archive_IsRefused` (a forged v1 archive is refused and the
  target is left untouched) and `TestAdminRestore_FailsOnFormatVersionMismatch`.
  **Not covered**: that no future reader is added behind a flag (the guard pins refusal of the v1
  shape, not the absence of code); a v2 archive's own signature gate is
  `INV-BACKUPFMT-*` / `manifest_sign_test.go`, not this entry.
