### Fixed
- **A DEK rotation's redo marker from an older binary no longer promotes another key change's
  pending DEK.** A marker without a pending-DEK hash (written before KEY-HYGIENE-1) cannot say
  which `dek.key.pending` its rotation staged. Start-up recovery now never promotes on such a
  marker: the pending file is moved aside to `dek.key.unbound-pending-<time>` (kept, not
  deleted) and a `SECURITY:` log line names it. If that older binary's own rotation had crashed
  before its rename, the start refuses on the DEK epoch (PostgreSQL) or secrets fail to decrypt
  (SQLite) until the operator installs the moved-aside file as `dek.key`.
- **`keyorix-server admin encryption upgrade-aad` also binds API tokens, API client secrets and
  password-reset tokens.** Rows that `auth-encryption migrate` encrypted without associated data
  (releases up to v0.91.0) are re-sealed to their owner or client ID under the current DEK.
  New `--dry-run` prints, per table, the rows the command would re-encrypt and how many are
  still in the legacy form, and writes nothing.

### Testing
- `KeyManager` without a key provider (test and library use only; the server always sets one)
  no longer writes `kek.salt` in place: it derives the KEK through the password provider, which
  stages the salt and renames it (`TestKeyManager_NoProviderSalt_TornWriteNextStartRecovers`).
- `TestEveryKeyMaterialWriterUpdatesTheManifest` (`internal/keyfiles`) now also checks that
  every function that creates or replaces a file in `internal/crypto`, `internal/keyfiles`,
  `internal/encryption`, `internal/encryptionops` and `server/admin` commits by staged rename,
  or is listed with the reason an in-place write is safe (report-only until a green nightly).
- `TestUpgradeAuthAAD_CoversEverySweepThatUpgradesLegacyRows` fails when a DEK-rotation sweep
  that upgrades legacy rows is missing from `upgrade-aad`.
