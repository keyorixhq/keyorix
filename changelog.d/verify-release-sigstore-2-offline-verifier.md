### Added

- `keyorix verify-release <dir> --trusted-root <file> --tag vX.Y.Z` now verifies the Sigstore signature of `checksums.txt` offline before checking the files: the bundle (`checksums.txt.sigstore.json`, `checksums.txt.bundle` or `--bundle`) must be signed by the keyorix release workflow for that tag (or `--certificate-identity` / `--certificate-oidc-issuer`, matched exactly), with a Fulcio certificate valid at the Rekor integrated time, an embedded SCT, and a Rekor entry whose signed entry timestamp, inclusion proof and checkpoint verify against the trusted root. Any failure exits 1 with one reason; `SIGNATURE VERIFIED` is printed only when the signature and every file passed. The verifier uses the Go standard library only. It needs the release to publish a `.sigstore.json` bundle; see "Signature, offline" in `docs/operator/verifying-releases.md`.

### Changed

- `keyorix verify-release` no longer refuses `--trusted-root`; without it the output still says `SIGNATURE NOT VERIFIED`.
