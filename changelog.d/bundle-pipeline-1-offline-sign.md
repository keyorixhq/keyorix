### Added

- **`keyorix-sign`, the offline signing tool for update bundles, licenses and RC gate probes.** Built with `scripts/release/sign/build.sh` from a clean checkout, it embeds that commit's `deploy/trust/update.pub` and `license.pub`, reads the private key only from a mode-600 file, refuses a key-id, key or validity end that does not match a committed line, checks `checksums.txt` and every file before it builds a bundle, and verifies each output with the production verifier before writing it.

### Documentation

- `docs/operations/trust-key-custody.md` has a "Signing" runbook: build the tool and record its SHA-256, check it offline, sign, move the outputs.

### Testing

- `scripts/release/sign` tests use in-memory keys only: wrong key-id, key not in the list, expired key, edited checksums, refused key files, and that every written bundle, license and probe verifies.
