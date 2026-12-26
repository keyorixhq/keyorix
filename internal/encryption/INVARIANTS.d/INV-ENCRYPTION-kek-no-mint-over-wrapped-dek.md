- **INV-ENCRYPTION-kek-no-mint-over-wrapped-dek** No KEK provider generates a new KEK file (the
  password provider's `kek.salt`, a cloud KMS provider's wrapped KEK, the TPM's sealed blob) while
  key material wrapped under the existing KEK is in the key directory: the wrapped DEK, a pending
  DEK write or the key-set manifest. A new KEK cannot unwrap that DEK, so the minted file would
  only sit next to the data as a second, wrong key. Every provider the live service builds gets
  the has-data probe (`internal/encryption/tpm_has_data.go` `wireHasDataProbe`, `useLive`); a
  missing KEK file with data present refuses before anything is written. Server start already
  refused this state in `ReconcileKeySet` (incomplete set), and the other key commands check
  that every key file exists first; the probe closes it for `admin encryption init`
  (`internal/encryptionops` `InitWithPassphrase`), which calls `Initialize` with neither, and
  where aws/gcp/azure-kms and password minted a KEK, failed to unwrap and left the file behind
  (KEYS-ROTATE-FIX-1 item 2, FABLE-INFOSEC-KEYS-1 F6).
  Only the `migrate-provider` target (`NewKeyProviderFromConfig`, `useMigrationTarget`) may
  generate over an existing DEK, because that DEK is re-wrapped under the new KEK. TPM keeps its
  stricter rule (no probe: refuse; INV-ENCRYPTION-tpm-no-mint-over-data); a KMS or password
  provider built bare, without the probe (tests driving a `KeyManager` directly), generates as
  before. Guard:
  `kek_no_mint_over_dek_test.go:TestKEKProviders_NeverMintOverAnExistingWrappedDEK` (every
  provider, server-start and init paths, with and without the manifest). A fallback chain
  moving past a refused primary does not mint either: the probe is wired on every provider in the
  chain (`newKeyProviderFromConfig`), guarded by
  `kek_no_mint_fallback_chain_test.go:TestKEKFallbackChain_RefusedPrimaryDoesNotMintInAFallback`
  (every primary x fallback pair, `insecure_allow_weaker_kek_fallback: true`; the control test
  `TestKEKFallbackChain_ControlBareFallbackMints` shows a probe-less fallback would mint).
  **Not covered**: the shamir/file/env/exec providers generate no KEK file and are not in the
  table (a fallback to one of them supplies an operator-given key, it mints nothing).
