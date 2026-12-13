### Fixed
- **A DEK rotation's redo marker from an older binary no longer promotes another key change's
  pending DEK.** A marker without a pending-DEK hash (written before KEY-HYGIENE-1) cannot say
  which `dek.key.pending` its rotation staged, so start-up now asks the KEK: a pending file that
  unwraps under the key directory's own KEK to a new DEK is that release's crashed rotation and
  is promoted as before (an upgrade after such a crash still starts on its own); one that does
  not unwrap was left by an unfinished `rotate-kek` or `migrate-provider` and is moved aside to
  `dek.key.unbound-pending-<time>` (kept, not deleted, named by a `SECURITY:` log line) while
  the server starts on its current DEK.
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
