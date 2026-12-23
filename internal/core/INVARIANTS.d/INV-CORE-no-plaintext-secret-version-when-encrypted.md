- **INV-CORE-no-plaintext-secret-version-when-encrypted** With a secret-value encryptor wired,
  `decryptVersionValue` never returns the stored bytes of a secret version whose encryption
  metadata is the plaintext marker (NULL, empty, `{}` or JSON `null`): every row this core writes
  with an encryptor is an envelope bound to the secret by its AAD, so a marker row is refused with
  "secret version <id> is not encrypted; encryption is enabled", on every caller of the chokepoint
  (value read, rollback, update compare, render, certificate inspect and expiry), in the same error
  class as malformed metadata. With no encryptor the marker row is the normal row shape and reads
  verbatim. The DEK sweep reports such a row as "secret version <id> is not encrypted" and does not
  convert it; the read path and the sweep share one definition of the marker. Guard:
  internal/core `TestSecretValue_UnencryptedRowRefusedWhenEncryptionEnabled`,
  `TestSecretValue_RollbackToUnencryptedRowRefusedWhenEncryptionEnabled`,
  `TestSecretValue_UnencryptedRowReadableWhenEncryptionDisabled`,
  `TestSecretValue_PlaintextRowRefusedWithEncryptorReadableWithout`,
  `TestVersionMetadataStatus_AgreesWithSweepPlaintextMarker`; server/grpc/services
  `TestSecretRead_UnencryptedRowMapsLikeMalformedMetadata`; internal/encryption
  `TestSweepSecretVersions_UnencryptedRowReportedByID`.
