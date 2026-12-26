# ADR-064: Air-gap update bundles — format, signing & offline verify (ADR-062 Phase 1a)

## Status

Accepted. Implements the **bundle** half of [ADR-062](adr-062-air-gap-updates.md) Phase 1;
see [air-gap-updates-design.md](air-gap-updates-design.md) §3. Builds on the Phase 0 trust
foundation (`pkg/trust`). Phase 1a added the format + `build`/`verify`; Phase 1b adds
`import` — verified, no-downgrade-gated, atomic **staging** of the components to a
directory. Loading images into the internal registry and the Helm upgrade stay the
operator's own steps by design; CI publication of the bundle is the remaining 1b piece.

## Context

Air-gapped and highly-regulated deployments — the data-sovereignty segment Keyorix targets
(defence, finance, government; NIS2/DORA supply-chain integrity) — cannot reach the
internet to pull GHCR images and GitHub-Release artifacts. They need a single, verifiable
file they can carry across the gap and check **offline**, with cryptographic provenance and
anti-downgrade, trusting only a key pinned into the binary — never a key shipped inside the
artifact.

Phase 0 (ADR-062, #441) already shipped the verify-only foundation: `pkg/trust`, a
purpose-scoped `ed25519` public-key registry that embeds trusted keys at build time via
`-ldflags` and **fails closed** (a plain `go build` trusts nothing). What was missing is the
bundle itself: a format, a way to build and sign it, and an offline verifier.

## Decision

Add `internal/bundle` and a `keyorix bundle` CLI with two commands.

**Format.** A bundle is a gzip-compressed tar. The first two entries are `manifest.json`
(version, `released_at`, `min_upgrade_from`, signing `key_id`, and every component pinned
by `sha256` + size) and `manifest.sig` (a detached `ed25519` signature over the exact
`manifest.json` bytes). All remaining entries are the pinned component files (images,
charts, CRDs, binaries, migrations). Signing the manifest transitively authenticates the
whole bundle: verify the signature, then verify each file's digest against the manifest.

**Trust.** Verification uses the `key_id` named in the manifest to select a key from the
**embedded** trust registry (`trust.PurposeUpdate`). It trusts only embedded, pinned keys —
a forged `key_id` is not in the registry, and an attacker cannot sign with a trusted
private key (the key never ships). The manifest is signed over its canonical (deterministic,
sorted-components) bytes, so the same inputs reproduce byte-identical, re-verifiable output.

**Note (2026-12-26, format only, trust model unchanged):** the manifest no longer carries
`key_id`. It carries `"format": 1`, `"product": "keyorix"` and `server_variant` and is decoded
strictly. `manifest.sig` is now a signature set naming the algorithm and key-id of each of
up to four signatures; the verifier picks the trusted key by that key-id and runs the key's own
algorithm. `bundle import` needs `--server-variant`. See
[security/signed-formats.md](security/signed-formats.md).

**Verify is streaming and fail-closed.** It reads the manifest + signature first (size-
bounded), checks the signature, then streams each component, hashing it against its pinned
digest with the read bounded to the pinned size (a decompression-bomb guard that also
rejects an oversized entry). It rejects an unlisted file, a missing component, a digest
mismatch, an unknown/untrusted key, or an unconfigured purpose — every failure mode returns
an error and surfaces nothing.

**Anti-downgrade.** `CheckUpgrade(installed)` refuses a bundle whose version is not strictly
newer than what is installed, and enforces `min_upgrade_from` (anti-skip). A first install
(empty installed version) passes. *(Where "installed" comes from, and the second floor that
`import` adds, are recorded in the amendment "Import floor as built" below.)*

**CLI.**
- `keyorix bundle build --src <dir> --version vX.Y.Z --key-id <id> --sign-key <pkcs8.pem>
  [--min-upgrade-from vA.B.C] --out <file>` — the issuance side (Keyorix/CI), signing with
  the offline private key minted by `keyorix trust keygen`. *(Removed from the public CLI
  since; see the Amendment at the end. The same flags are taken today by
  `scripts/airgap-proof/airgapkit bundle-build`.)*
- `keyorix bundle verify <file> [--installed-version vX.Y.Z]` — the air-gapped operator
  side, verifying offline against the embedded pinned key and reporting version, key-id, and
  components. Fails closed.

**As shipped in v0.97.0 (checked 2026-12-01, [operations/airgap-proof.md](operations/airgap-proof.md)).**
`bundle build` is not in any shipped binary: it was removed from the public CLI
(`docs/cli-migration.md`) and has no replacement in this repository.
`scripts/airgap-proof/airgapkit bundle-build` takes the flags above (`--src`, `--version`,
`--key-id`, `--sign-key`, `--min-upgrade-from`, `--out`) for a proof or a test. The shipped
`keyorix` also embeds **no** update key: a release binary refuses every bundle
(`no trusted keys configured for purpose`) until a release is built with the key.

## Alternatives considered

- **Sign each artifact separately (cosign/sigstore).** Strong tooling, but sigstore's
  default flow is online (transparency log, Fulcio) — the opposite of air-gap — and it
  fragments provenance across many signatures. A single signed manifest pinning everything
  is one artifact, one signature, offline by construction.
- **Detached signature + checksums.txt (the existing release output).** Already SHA-256s
  the artifacts, but the checksum file is unsigned and the artifacts are many files, not one
  carriable, anti-downgrade-aware unit.
- **Buffer the whole bundle to verify.** Simpler, but images make bundles large; streaming
  + per-entry size bounds keep verification memory-flat and bomb-resistant.

## Consequences

- Additive and behaviour-neutral: no caller verifies bundles at runtime yet, and a non-
  release build embeds no keys (every verify fails closed). Producing signed bundles is an
  operational step gated on embedding the production update key.
- `import` stages verified components to disk through one streaming pass shared with
  `verify` (`process`), gating no-downgrade *before* any write and writing each component
  atomically (temp + rename) so a digest failure never leaves a poisoned file. Loading the
  staged images into an internal registry and the Helm upgrade stay operator-controlled —
  the CLI prints those steps rather than performing them. `import` is the first
  license-gated commercial feature (`airgap_updates`, ADR-065 Phase 2c); `verify` is free.
- Remaining 1b work: CI wiring (`bundle build` as a `release.yml` step publishing the
  bundle as a release asset) once a production update-signing key is embedded, and an
  optional server-side audit event when an import runs. (Since `bundle build` is no longer
  a CLI command, that step needs the planned production signing tool.)
- Maps to a future "supply-chain integrity" compliance control (NIS2 Art. 21, DORA ICT
  third-party risk, ENS `op.exp.*`).

**Amendment (decision, 2026-12-25): import floor as built.** `keyorix bundle import` applies
two floors, and neither of them knows what server is running:

1. **Replay floor = the version of the CLI binary that runs the import.** `replayFloor()`
   returns `cliversion.Version` (`cli/cmd/bundle.go:334-335`) and is passed as
   `ImportOptions.ReplayFloor` (`cli/cmd/bundle.go:189`, field at
   `pkg/bundleverify/import.go:40-44`). A bundle older than the CLI is refused; the same
   version or newer passes (`Manifest.BelowReplayFloor`, `pkg/bundleverify/import.go:101`).
   `--allow-older-bundle` is the only way past it and is reported in the output.
2. **No-downgrade and anti-skip against the import record.** `CheckUpgrade`
   (`pkg/bundleverify/bundleverify.go:884-894`) refuses a bundle that is not strictly newer than
   the installed version. That version comes from the record of the last import: the marker in
   `--dest`, cross-checked against the external install-state record kept outside `--dest`
   (`pkg/bundleverify/install_state.go:14-26`, `KEYORIX_BUNDLE_STATE_DIR`, then
   `XDG_CONFIG_HOME`, then `$HOME/.keyorix`), so deleting `--dest` is detected
   (`ErrInstallStateReset`, cleared only by `--reset-install-state`). For a new `--dest` with no
   record, `--installed-version` is required (`cli/cmd/bundle.go:319-323`); its value is the
   operator's statement of what runs, not something the CLI checks. `--force` without it skips
   this floor and says so.

So a host operator who keeps an old CLI and imports into a new directory with a low
`--installed-version` can stage an older, validly signed bundle without an override flag.
Staging is not deployment: loading the images and the Helm upgrade stay the operator's steps.
The control against running an older server on data written by a newer one is server-side:
the schema-epoch floor of [ADR-097](adr-097-schema-epoch-downgrade-guard.md) and
[ADR-101](adr-101-schema-epoch-compatibility-floor.md)
(`internal/storage/factory_schema_epoch.go`), which refuses to start a binary below the
compatibility floor recorded in the database. Asking the running server for its version at
import time was not chosen: an offline staging host may not reach the server. Source:
FABLE-INFOSEC-SUPPLY-1 F4, decision D4 (a).

**Amendment (docs correction, 2026-12-17):** the code is in `pkg/trust`, `pkg/bundleverify` (build, sign, verify, import; `internal/bundle` only re-exports it) and `pkg/licenseverify`; `keyorix bundle build` is no longer in the CLI, signing today is done with `scripts/airgap-proof/airgapkit` (test keys only), and a production signing tool is planned (no date). Found by TRUST-AUDIT-1; status and decision unchanged.
