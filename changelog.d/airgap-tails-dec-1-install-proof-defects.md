### Fixed
- **`bundle import` no longer fails after staging on a clean account (#4892).** The install-state directory's parent (`~/.keyorix`) is now created (0700) without following symlinks; a symlinked parent is refused. `KEYORIX_BUNDLE_STATE_DIR` (and `-` to disable the record) is documented in `docs/AIRGAP_RUNBOOK.md`.
- **A refused `bundle import` leaves `--dest` untouched (#4893).** Components are staged in a private directory inside `--dest` and moved into place only after every component, the archive tail and the signature verified; before, the components preceding a bad one stayed in `--dest`. The integrity checks and their order are unchanged.
- **`bundle import` names the missing feature.** An in-date license without `airgap_updates` is refused with the feature and the license's features named, not `requires a valid license (current state: active)`.

### Testing
- **Air-gap proof harness hardening (#4894).** `scripts/airgap-proof/prepare-connected.sh` verifies `checksums.txt` with cosign before reading file names from it, rejects names with `/` or `..`, and pins the cosign download by SHA-256; `install-flow.sh` redacts the TOTP secret, the otpauth `secret=` and recovery codes from the transcript and passes its paths to `sh -c` as positional parameters; `airgapkit license-issue` parses the key with `licenseverify.ParsePrivateKeyPEM`. `scripts/airgap-proof/selftest.sh` checks the name filter and the redaction.

### Documentation
- `docs/operations/airgap-proof.md` marks open product defects 4 and 5 closed.
