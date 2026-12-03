- **INV-PRIVATECA-create-once-fail-closed** The CA is created at most once per database: under
  `Store.WithCreationLock` (PostgreSQL: the key-initialisation advisory lock shared by every
  replica; SQLite: the server's lifetime exclusive key-directory lock) the row is read, created
  only when absent with `INSERT ... ON CONFLICT DO NOTHING`, and read back. A row that cannot be
  read, an issuer key that does not decrypt under the DEK with the row-bound AAD
  (`encryption.TLSCAIssuerKeyAAD`), or configured names outside the CA's constraints refuse the
  start; nothing replaces the stored CA. In `root_key: export` mode the CA is created only when
  an absolute export path outside the data directories (new file) and a passphrase from
  `KEYORIX_CA_ROOT_KEY_PASSPHRASE`/`_FILE` or a 0600 `root_key_passphrase_file` exist, and only
  after the export was written, read back and decrypted to the new root; on any later failure the
  export file is removed. `tls.ca_created` is written (at least once) before the CA is used.
  Guard: `internal/privateca` `TestOpen_CreatesOnceThenReusesTheRow`, `TestOpen_ExportRefusals`,
  `TestOpen_UndecryptableRowFailsClosed`, `TestOpen_NamesOutsideTheCARefused`,
  `TestOpen_CACreatedAuditFailure`, `TestOpen_ConcurrentStartsCreateOneCA`,
  `TestGormStore_SQLite_CreateOnceRestartAndConcurrentStarts`, and pg-gated
  `TestGormStore_Postgres_TwoReplicasCreateOneCA` (independent connections; red 5/5 with the
  lock bypassed, the second replica refuses). **Not covered**: on SQLite two processes racing on
  one file are not serialised by this package; the loser refuses to start (its export path is
  taken), it never serves a second CA.
