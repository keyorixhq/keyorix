### Fixed
- **`keyorix bundle import` works after the update signing key is rotated or expires (T-11).** The import used to check the previous import's signed manifest record in `--dest` against the keys the CLI trusts *now*. After a rotation, or once the old key passed its validity date, every bundle into an existing `--dest` was refused, including bundles signed by the new key. Each import now pins its record in the install-state record outside `--dest` (SHA-256 of the record, key-id and import time). A later import accepts a record under a retired or expired key only when it matches that pin, and prints which key it accepted and why. New bundles are still checked against the current keys only, so a retired or expired key still refuses a new bundle. An edited record, a record signed later with the retired key, or one signed by a key that was never trusted is still refused, with nothing staged.
- **The refusal says what happened and what to do.** It names the key-id, the version and release date of the previous import, why nothing vouches for it (no install-state record, one written by an older CLI, tracking off, or a record that does not match), and the way out: a new, empty `--dest` (same path: `--reset-install-state --installed-version <running version>`).

### Changed
- **Import one bundle with this release into each `--dest` before you retire an update key.** A `--dest` last imported by an older CLI has an install-state record without the pin. After the rotation its next import is still refused, as before, but now with the message above. See the section "`bundle import` keeps working after the update signing key is rotated" in `docs/UPGRADING.md`.

### Added
- `trust.KeyRegistry.AddValidUntil` adds a key with a last valid day, as an embedded `keyID=base64@YYYY-MM-DD` entry does.

### Testing
- `pkg/bundleverify`: `TestImportAfterRotation`, `TestImportAfterRotation_PreviousRecordStillChecked`, `TestImportAfterKeyExpiry`, `TestImportAfterRotation_ResultNamesRetiredKey`, `TestImportAfterRotation_RefusalIsKeyNotTrusted`, `TestImport_InstallStatePinsManifestRecord`. `cli/cmd`: `TestBundleImport_AfterKeyRotation`, `TestBundleImport_AfterKeyRotationRefusalSaysWhatToDo`. `pkg/trust`: `TestAddValidUntil`.
