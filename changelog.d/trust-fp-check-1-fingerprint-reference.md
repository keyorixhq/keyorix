### Security

- **`make release` compares the embedded trust key fingerprints with an out-of-band reference (TRUST-FP-CHECK-1).** The new `make trust-fingerprints-check` step runs after `make trust-keys-check`: with `TRUST_FINGERPRINTS_REF=<file>` (a file kept outside the repository, one `<purpose> <key-id> <fingerprint>` line per key, written at the key ceremony) it stops the release, naming the key-id, for a key with no reference line, a reference line with no key or a different fingerprint. Without a reference it prints an `UNVERIFIED` banner and passes, unless `TRUST_FINGERPRINTS_REQUIRED=1`. The fingerprint is `pkg/trust.Fingerprint`.

### Added

- **`make trust-fingerprints`** prints the fingerprint block for the release notes and the security page; `scripts/release/trust-fingerprints.sh print` prints the reference format.

### Documentation

- `docs/operations/trust-key-custody.md`: "Fingerprint reference", how to record the reference on a machine other than the key custodian's laptop, run the check at release and publish the block.

### Testing

- `scripts/release/trustembed`: `TestTrustFingerprintCases` (equal, swapped, added and dropped key, wrong-length and upper-case digests, CRLF and a byte-order mark, a key replaced by a make variable), `TestTrustFingerprintsWithoutReference`, `TestTrustFingerprintsPrintIsTheReferenceFormat`, `TestTrustFingerprintsSameVerdictUnderEveryShell`, `TestReleaseRunsTheFingerprintCheck`.
