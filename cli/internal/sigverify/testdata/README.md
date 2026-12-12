# sigverify test data

Real production Sigstore data, so the verifier is exercised on more than the
fixtures it builds for itself (`sigtest`). Both files are used unmodified.

| File | Source | SHA-256 |
|------|--------|---------|
| `public-good-trusted-root.json` | `examples/trusted-root-public-good.json` in `github.com/sigstore/sigstore-go` v1.4.1 (Apache-2.0) | `6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66` |
| `cosign-v3.0.6-darwin-amd64.sigstore.json` | release asset `cosign-darwin-amd64.sigstore.json` of https://github.com/sigstore/cosign/releases/tag/v3.0.6 | `72a4931a5f0ba269485f3ea7e703b8236083a92125534a8f725b909609de9cab` |

The bundle signs `cosign-darwin-amd64` v3.0.6, whose SHA-256
`4c3e7af8372d3ca3296e62fa56f23fcbb5721cc6ac1827900d398f110d7cd280` is listed in
that release's `cosign_checksums.txt`; the test verifies against that digest, so
the 50 MB binary is not needed. Signer: `keyless@projectsigstore.iam.gserviceaccount.com`,
issuer `https://accounts.google.com`. It is a Rekor v1 `hashedrekord` 0.0.1 entry
(log index 1244821640) with a signed entry timestamp, an inclusion proof and a
signed checkpoint, and a Fulcio certificate with an embedded SCT.

The trusted root also lists the Rekor v2 Ed25519 log, which sigverify does not
use; the test shows such keys are skipped rather than rejected.
