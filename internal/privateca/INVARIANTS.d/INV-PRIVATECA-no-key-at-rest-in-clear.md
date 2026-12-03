- **INV-PRIVATECA-no-key-at-rest-in-clear** No private key is written in clear: the issuer key
  only sealed under the DEK (`tls_ca.issuer_key_enc`, re-encrypted by `encryption.SweepAllTables`
  on DEK rotation, refused there without an AAD version); the root key only as the
  passphrase-encrypted export (or nowhere, `discard`); leaf keys nowhere. Logs, audit
  descriptions and the banner carry fingerprints, serials and names only. Guard:
  `internal/privateca` `TestNoKeyMaterialInStoreLogsOrAudit`, `scanRow` in the SQLite and
  PostgreSQL store tests (every column read raw); `internal/encryption`
  `TestSweepTLSCA_RotatedIssuerKeyOpensUnderNewDEK`, `TestSweepTLSCA_NonAADEnvelopeRefused`,
  `TestSweepCompleteness_EveryEncryptedModelFieldHasASweep` (`expectedSweptFields`).
