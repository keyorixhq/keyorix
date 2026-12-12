### Fixed
- **KMS-wrapped KEK and KEK salt are written atomically on first start.** The `aws-kms`,
  `gcp-kms` and `azure-kms` providers' wrapped KEK and the `password` provider's `kek.salt` are
  now written to `<file>.init`, fsynced, renamed into place and the directory fsynced, the
  sequence the TPM sealed blob and the wrapped DEK already use (ADR-041). A crash or a full
  disk during the first start no longer leaves a truncated blob or salt that blocks every
  later start; the next start writes the file again. A failed write leaves no staging file.

### Testing
- `TestFirstRunKeyFile_FaultLeavesNoTornFile` (`internal/crypto`) stops the first write of
  each file at the write, rename and directory-sync step, by error and by simulated crash,
  and checks that nothing torn reaches the final path and the next start recovers;
  `TestWriteKeyFileAtomic_FaultBeforeRenameKeepsOldFile` checks that an existing file is
  untouched by a failure before the rename.
- `TestFirstRunKeyFile_TornWriteNextStartRecovers` tears the real first write with a 7-byte
  file size limit (`RLIMIT_FSIZE`, no seam): before this change 7 bytes stayed at the final
  path and every later start refused them.
