# ADR-062: Air-gapped updates & offline license validation

## Status

Accepted (design). Implementation phased; see
[air-gap-updates-design.md](air-gap-updates-design.md).

## Context

Air-gapped, regulated customers (defence, finance, government — the data-sovereignty
segment Keyorix targets) cannot reach the internet. Today updates ship as GHCR images +
GitHub-Release artifacts (network-bound, no single verifiable carry-across artifact), and
there is no commercial entitlement mechanism (the product is AGPL-3.0). To answer an
air-gap prospect with "designed, ~4 weeks to ship," the architecture is decided now and
built on first pull (roadmap P2 #15).

Existing signing is **HMAC** (KEK-derived via HKDF-SHA256, symmetric) for evidence/audit
integrity — the verifier holds the key. The audit-checkpoint signing key and the
evidence-signing key are derived from the KEK, not the DEK, so a DEK rotation does not
change them (`deriveAuditCheckpointKey` and `deriveEvidenceSignKey` in
`internal/encryption/keymanager_lifecycle.go`; `TestAuditCheckpointKey_StableAcrossDEKRotation`
in `internal/encryption/audit_checkpoint_key_test.go`). That model cannot work across an air gap, where the customer must
verify *without* the signing secret.

## Decision

Adopt two cryptographically-verifiable, offline mechanisms, both built on **asymmetric
`ed25519`** signatures with **embedded, pinned public keys** (verify the trust chain, not
a self-described signature):

1. **Update bundles.** A single signed tarball wrapping the release artifacts (images,
   CLI/agent/operator/MCP binaries, charts, CRDs, migrations) with a `manifest.json` that
   pins every component by sha256 and an `ed25519` `manifest.sig`. Customer-side
   `keyorix bundle verify`/`import` verifies against the embedded update-signing public
   key, enforces no-downgrade, and stages artifacts into the internal registry. The
   private key never ships; the public key's fingerprint is published out-of-band.

2. **Offline license validation.** A signed (`ed25519`, separate keypair) license token
   carrying licensee/plan/features/`not_after`/optional `deployment_id`, verified locally
   against the embedded license public key. **Enforcement is fail-safe**: a
   missing/expired/invalid license degrades to the AGPL community baseline with a loud
   admin warning + audit event — it never denies access to existing secrets or stops the
   server (availability is a security property; a license lapse must not brick a secrets
   manager). It gates commercial features only. No phone-home.

Delivery is phased (keypairs+embedding → bundles → licensing → hardening), each phase its
own ADR; nothing changes default behaviour until built.

## Alternatives considered

- **Reuse the existing HMAC signing.** Rejected: symmetric — the customer would need the
  signing secret to verify, which is exactly what must not leave Keyorix.
- **Online license check / phone-home.** Rejected: defeats the air-gap requirement and
  adds an egress channel regulated buyers forbid.
- **Hard license enforcement (shutdown on expiry).** Rejected: bricking a running secrets
  manager on a license lapse is a worse outage than any revenue it protects; fail-safe
  degradation with audit is the correct posture.
- **Sign the bundle with the in-bundle key / cosign-keyless.** Rejected: keyless/OIDC
  provenance needs network; a key carried in the bundle is forgeable. Pin an embedded
  public key.
- **Single keypair for both.** Rejected: separate update- and license-signing keys keep
  blast radii independent.

## Consequences

- Two `ed25519` keypairs become release/issuance infrastructure; their public keys are
  embedded at build time and rotated via `key_id` + a transition window.
- New CLI surface (`bundle build|verify|import`, `license issue|install|status`) and a
  `release.yml` bundle-assembly step land in later phases. *(Docs correction, see the
  Amendment below: `bundle build` and `license issue` were later removed from the public CLI;
  only `bundle verify|import` and `license install|status` ship.)*
- A "supply-chain integrity / verifiable updates" control can be added to the compliance
  posture (ADR-051) once bundles ship, mapping to NIS2/DORA/ENS supply-chain provenance.
- The mechanism composes with, and does not replace, AGPL-3.0 or the existing HMAC
  evidence/audit integrity.

**Amendment (docs correction, 2026-12-17):** the verify side lives in `pkg/trust`, `pkg/bundleverify` and `pkg/licenseverify`; `bundle build` and `license issue` are no longer in the public CLI, and signing today is done with `scripts/airgap-proof/airgapkit` (test keys only), with a production signing tool planned (no date). Found by TRUST-AUDIT-1; status and decision unchanged.

## Key validity end and what it signed

**Amendment (decision D1 (a), 2026-12-25).** Every trust key line carries a validity end
(`keyID=base64@YYYY-MM-DD`); a binary refuses the key from 00:00 UTC of the next day by its own
clock (`ErrKeyExpired`, `pkg/trust/trust.go:52-55`, message built at `pkg/trust/trust.go:251`;
`TestVerify_KeyValidityEnd` in `pkg/trust/validity_test.go`). From then on every bundle and
every licence signed with that key is refused, also ones signed before the date: a licence
whose own `not_after` is later evaluates to `invalid` (`pkg/licenseverify/licenseverify.go:257-258`),
and because `keyorix bundle import` is gated by the licence (`cli/cmd/bundle.go:266-275`) the
import of the bundle that would bring the successor key is refused too. A new bundle under an
expired update key is refused by design (`TestImportAfterKeyExpiry` in
`pkg/bundleverify/rotation_expiry_test.go`). An air-gapped site receives new keys only inside a
new binary.

Decision: keep the hard cut-off, the only revocation-like control a shipped binary has, and add
three machine-checked rules before the first key is issued:

1. The issuing tool refuses a licence whose `not_after` is later than its signing key's
   validity end.
2. The release key gate refuses to build when a purpose has no key valid for the whole support
   period ([ADR-067](adr-067-release-lifecycle-support-policy.md)) of the line being built.
3. A release built within a fixed margin of a key's end must embed the successor key.

The dates of the first keys are therefore chosen from the support period of the lines that will
embed them, not 2028-06-30 by default ([operations/trust-key-custody.md](operations/trust-key-custody.md#validity-end-per-key)).
None of the three rules is built yet; until they are, the custodian checks them by hand at
issuance and at release. The compromise procedure for this model is
[operations/incident-response.md section 6](operations/incident-response.md#6-signing-and-trust-key-rotation-issue-4889).

Rejected: accepting a signature after the key's end when the artefact's own signed date is
before it (the date is signed by the same key, so a stolen key can backdate, and the cut-off
stops being a control); keys without a validity end (removes the only time limit on a stolen
key). Source: FABLE-INFOSEC-SUPPLY-1 F1, decision D1.
