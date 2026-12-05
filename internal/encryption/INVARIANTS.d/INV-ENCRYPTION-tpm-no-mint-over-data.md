- **INV-ENCRYPTION-tpm-no-mint-over-data** The TPM KEK provider seals a new KEK only when its
  blob is missing AND a has-data probe positively reports that nothing is wrapped under the
  KEK yet (ADR-117 D5, D21.1). The live service wires the probe to the wrapped DEK, a pending
  DEK write and the key-set manifest (`internal/encryption/tpm_has_data.go`); a provider with
  no probe, a probe that reports data, or a probe that fails refuses with the `blob-missing`
  class before the TPM is opened and writes nothing. Only the `migrate-provider` target builder
  (`NewKeyProviderFromConfig`) may seal over an existing DEK, because that DEK is re-wrapped
  under the new KEK. Every refusal carries one class (`tpm-unavailable`, `blob-missing`,
  `blob-unreadable`, `not-this-tpm`, `tpm-command-failed`, `blob-write-failed`) and no key or
  blob bytes. The first seal commits the blob through `<blob>.pending`, fsync, rename and a
  directory fsync, so an interrupted seal leaves no torn blob. Guard:
  `internal/encryption/tpm_boot_blob_missing_test.go` (`TestTPMBoot_BlobMissingWithDEKRefuses`,
  `TestTPMBoot_MigrationTargetMaySeal`), `internal/crypto/tpm_classes_test.go`
  (`TestTPMKeyProvider_NeverMintsWithoutNoDataProof`, `TestTPMBoot_DeviceMissing_Class`,
  `TestTPMBoot_NotThisTPM_Class`, `TestTPMBoot_BlobUnreadable_Class`,
  `TestTPMErrors_CarryNoKeyOrBlobBytes`), `internal/crypto/tpm_blob_write_test.go`
  (`TestTPMInit_TornBlobWrite_NextStartRecovers`, `TestTPMInit_ENOSPC_LeavesNoBlob`).
  **Not covered**: a real `/dev/tpmrm0` under the shipped unit (pending hardware / e2e VM);
  a fallback chain still moves past a TPM refusal under the existing `AllowWeakerFallback`
  rules (ADR-117 D16 tightens that for policy modes, which do not exist yet).
