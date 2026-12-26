### Security

- **The release body prints the trust key fingerprints, and the server image build checks the binary against them (TRUST-FP-RELEASE-1).** With `TRUST_FINGERPRINTS_REF=<file>` set, `scripts/release/release-notes.sh` adds a "Release trust keys" block to a stable release's notes, copied from the reference file the release check reads. `server/Dockerfile` compares the key lists embedded in the server binary of a `v<digit>` tag build with the reference (build secret `trust_fingerprints`) and fails the build, naming the key-id, on a missing, extra or different fingerprint. Without a reference both skip with a logged `UNVERIFIED` notice, unless `TRUST_FINGERPRINTS_REQUIRED=1`. Inert until the workflows pass the reference; the block is not signed.

### Added

- `scripts/release/trust-fingerprints.sh check-binary BINARY [REF]` and `notes-ref [REF]`, sharing one reference parser with `check`.

### Testing

- `scripts/release/trustembed`: `TestTrustFingerprintsCheckBinary`. `scripts/release`: `TestReleaseNotesSelfTest` now runs `release-notes-selftest.sh` (case 8, the fingerprint block). `deploy`: `TestDockerfileChecksTrustFingerprintsOfTheBinary`, `TestDockerignoreKeepsTrustFingerprintInputs`.
