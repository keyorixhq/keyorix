- **INV-ENCRYPTION-tpm-blob-format** The TPM provider's sealed-blob reader accepts a v1 document
  (`{public, private}`, no `format` field) for good and never rewrites it, writes new blobs as
  `keyorix-tpm-seal/v2` with mode `none`, and refuses, as `blob-unreadable` and before the TPM is
  opened, any other `format` value, any other mode, a v2 document with a missing, mis-sized or
  unknown field, and trailing data. A v2 blob whose recorded storage-root-key name differs from the
  regenerated SRK is refused as `not-this-tpm` before the sealed object is loaded; an unsealed key
  that does not match the blob's `kek_id` is wiped and refused. Why: ADR-117 D4 and D7 (a later
  version's policy blob must never be half-read, and a swapped parent must not receive the sealed
  object). Guard: `internal/crypto/tpm_blob_v2_test.go` (`TestTPMBlobV1_StillUnseals` against the
  committed v1 fixture, `TestTPMBlobUnknownFormatRefused`, `TestTPMBoot_SRKNameMismatchRefuses`,
  `TestTPMBlobV2_KEKIDMismatchRefuses`) and `FuzzTPMBlobV2Parse`. **Not covered**: the SRK pin is
  a field of the file, so whoever can rewrite the blob can strip it (the document is then v1 and
  the TPM's own `TPM_RC_INTEGRITY` refusal still applies, INV-ENCRYPTION-27); a real chip and the
  device path (pending hardware); PCR policy modes, which this reader refuses.
<!-- section: Shamir / TPM key custody (ADR-038) -->
