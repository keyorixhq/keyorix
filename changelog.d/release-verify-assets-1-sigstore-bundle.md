### Fixed

- **`verify-release.sh` accepts the Sigstore bundle the release publishes.** `release.yml` attaches `checksums.txt.sigstore.json` next to `.sig`/`.pem`, but `release.assets` expected exactly 32 names and FAILed on it, so the first release with the bundle, and the `verify-release` leg of the RC gate, would have failed. The expected set is now 33 assets; a release without the bundle (v0.97.0 and earlier) still passes and the line says it is a pre-bundle release. The self-test that compares the expected names with the build now reads every `dist/` path of the cosign step, `--bundle` included (#6420).

### Added

- **`verify-release.sh` verifies `checksums.txt.sigstore.json`** (`release.signature.bundle`): `cosign verify-blob --new-bundle-format --bundle` over the same private copy of `checksums.txt`, with the identity and issuer pinned for the `.sig`/`.pem` check. The new `--trusted-root FILE` option passes a Sigstore trusted root to it. A bundle that is not a Sigstore bundle, cannot be read, names another signer or does not sign `checksums.txt` is a FAIL. Without cosign the check is a signature SKIP that `--allow-skip` does not cover. In a release made before the bundle it is a SKIP that `--allow-skip` does cover. See `docs/operator/verifying-releases.md`.
