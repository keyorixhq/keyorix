### Added

- **`verify-release.sh --require-bundle`** (the RC-gate mode): `release.signature.bundle`, the `cosign verify-blob --bundle checksums.txt.sigstore.json` check with the identity and issuer pinned to `release.yml` at the tag, must PASS. A missing bundle, no cosign, or a cosign too old for the bundle is a FAIL instead of a SKIP. Without the flag, no cosign or a too-old cosign stays a signature SKIP (exit 2, not covered by `--allow-skip`), and a missing bundle (a release made before it) stays a plain SKIP. No other check changes.

### Fixed

- **`verify-release.sh` no longer tries the bundle check with a cosign that cannot do it.** verify-blob reads the Sigstore protobuf bundle from cosign 2.4.0. With `--trusted-root`, cosign before 2.6.0 still fetches the trust root from the Sigstore TUF mirror, so on an isolated host the check could FAIL on a good release. Both cases are now a SKIP that names the cosign version and prints the command to run elsewhere. `--help` and `docs/operator/verifying-releases.md` now say what the bundle check verifies offline (signature, Fulcio chain, identity, Rekor inclusion proof against the trusted root) and that the `.sig`/`.pem` check still needs the Rekor log.
