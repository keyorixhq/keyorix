### Security
- **TPM key provider no longer seals a new KEK over existing data.** When the sealed blob is
  missing, the `tpm` provider now generates a KEK only if no wrapped DEK, pending DEK write or
  key-set manifest exists; otherwise it refuses with `blob-missing` before touching the TPM
  (ADR-117 D5). Before, it sealed a fresh KEK that could not unwrap the existing DEK, for every
  caller that reached it. `migrate-provider --to-type tpm` is unchanged.
- **TPM provider refusals are classified.** Each failure is one of `tpm-unavailable`,
  `blob-missing`, `blob-unreadable`, `not-this-tpm`, `tpm-command-failed` or
  `blob-write-failed`, with the path and a next step. A device that is missing or not
  openable is reported as such instead of "not the sealing TPM, or the sealed blob is
  corrupt". The messages carry no key or blob bytes.

### Fixed
- **TPM first seal is written atomically.** The sealed blob is written to `<blob>.pending`,
  fsynced, renamed into place and the directory fsynced, so a crash or a full disk during
  first start no longer leaves a truncated blob that blocks every later start.
