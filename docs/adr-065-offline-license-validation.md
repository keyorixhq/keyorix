# ADR-065: Offline license validation (ADR-062 Phase 2)

## Status

Accepted. Implements the **licensing** mechanism of
[ADR-062](adr-062-air-gap-updates.md); see [air-gap-updates-design.md](air-gap-updates-design.md)
§4. Builds on the Phase 0 trust foundation (`pkg/trust`, `PurposeLicense`). Phase 2a is
the token + offline evaluation + CLI; **Phase 2b** wired it into the server (startup load, a
nil-safe fresh-evaluating gate on the core, a startup audit event, `GET
/api/v1/license/status`); **Phase 2c** (this revision) designates the **first commercial
feature** — `airgap_updates`, gating `keyorix bundle import`, and adds the opt-in `license_expiry`
background reminder that notifies install-wide admins ahead of a lapse. Dashboard surfacing
(`web/`) remains.

## Context

Keyorix is AGPL-3.0 with no commercial entitlement mechanism. A paid tier for air-gapped
customers (defence/finance/government) needs a license that validates **without phoning
home** — there is no egress to a license server, and a phone-home would itself be an
exfiltration channel a regulated buyer would reject.

The Phase 0 trust registry already supports a `license` purpose with an embedded, pinned
`ed25519` public key (separate keypair from update signing, so the blast radii are
independent). What was missing is the license token, its offline evaluation, and the CLI.

## Decision

Add `internal/license` and a `keyorix license` CLI (`issue`, `install`, `status`).

**Token.** A compact `base64url(payload).base64url(sig)` token. The payload is JSON:
`licensee`, `plan`, `features[]`, `issued_at`, `not_after`, optional `deployment_id`,
optional `max_seats`, and the signing `key_id`. The signature is `ed25519` over the exact
payload bytes; verification decodes the payload bytes from the token and verifies against
the **embedded** license key named by `key_id` — trust follows the pinned chain.

**Note (2026-12-26, format only, trust model unchanged):** the token is now
`base64url(payload).base64url(signature set)`. The payload carries `"format": 1` and no
`key_id`, requires `issued_at`, and is decoded strictly; the signature set names the algorithm
and key-id of each signature. See [security/signed-formats.md](security/signed-formats.md).

**Fail-safe enforcement — the deliberate inverse of update bundles.** Bundles are
fail-CLOSED (an unverifiable bundle must never be trusted). A license is **fail-SAFE**:
`Evaluate` never returns an error. Every failure mode — no token, malformed token, bad
signature, untrusted/absent key, expiry beyond grace, deployment-binding mismatch —
degrades to the **community baseline** (no commercial features) with a `Reason` the caller
surfaces as a prominent admin warning and an audit event. It never deletes data, never
denies access to existing secrets, and never stops the server: for a secrets manager,
availability *is* a security property, and a license lapse must not brick production.
Enforcement gates **commercial features only**, through a single `Status.HasFeature` gate.

**States.** `active` (valid, in date) and `expiring_soon` both grant features;
`expiring_soon` covers the window before `not_after` *and* a configurable post-expiry
**grace** period (features are retained during grace so the server doesn't lose
entitlement the moment a license lapses — it warns instead). `expired` (past grace),
`invalid` (unverifiable / deployment-mismatch), and `none` (no license) all drop to
baseline.

**Anti-abuse (proportionate).** An optional `deployment_id` binds a license to one
deployment; a mismatch degrades to baseline with a warning, it does **not** shut down.
Expiry + signature defeat forgery and replay. No phone-home means no exfiltration channel.
*(Amended 2026-12-25, see "deployment_id is a label" below: the binding names a deployment
for audit and support; it does not stop a copy.)*

**CLI.** `issue` (Keyorix-internal, signs with the offline license key; removed from the public CLI
since, see the Amendment at the end) prints a token;
`install` validates a token and stores it at `0600` (refusing to store an unverifiable
one) for the server to load; `status` reports the locally-evaluated entitlement. A plain
(non-release) build embeds no license key, so every token evaluates to `invalid` →
baseline — and still exits cleanly, never denying.

**As shipped in v0.97.0 (checked 2026-12-01, [operations/airgap-proof.md](operations/airgap-proof.md)).**
`license issue` is not in any shipped binary (removed from the public CLI,
`docs/cli-migration.md`); `scripts/airgap-proof/airgapkit license-issue` mints a token for a
proof or a test. The published `keyorix` and `keyorix-server` embed **no** license key, so
`license status` reports `invalid` for any token and `license install` refuses it. With a
build that embeds a test key, `active`, `expired`, `invalid` and the feature gate on
`bundle import` all behave as described here, and an expired license leaves secret reads and
the server running.

## Alternatives considered

- **A real JWS/JWT library (EdDSA).** Standards-conformant, but pulls a dependency for a
  format we fully control; the compact `payload.sig` form is a few lines, dependency-free,
  and consistent with `pkg/bundleverify` and `pkg/trust`.
- **Online license check / floating seats.** Rejected outright — the whole point is no
  phone-home for air-gapped buyers; seats are informational (`max_seats`), not enforced
  online.
- **Fail-closed enforcement (deny on invalid license).** Rejected: bricking a running
  secrets manager on a license lapse is a worse outcome than running the community
  baseline. Fail-safe is the explicit ADR-062 posture.

## Consequences

- The first commercial feature is `airgap_updates`, gating `keyorix bundle import` (2c).
  It was chosen because it strips nothing from community source builds — import already
  requires the embedded update-signing key only release builds carry — and it is the
  air-gap tier's flagship by design (ADR-062). `bundle verify` stays free. The gate is
  fail-safe: a missing/expired/invalid license simply means the feature is off and import
  is refused with an actionable message; it never touches a running deployment.
- A non-release build trusts no license key, so evaluation is always baseline; gating is a
  no-op there (and import is impossible anyway without the embedded update key).
- The design's "validate on a periodic timer" is realised by the gate evaluating **freshly
  on every call** rather than caching a status and re-checking on a timer — a license that
  lapses while the server runs is observed on the next `Status()`/`HasFeature` call, with no
  goroutine to manage. `Evaluate` is cheap (one ed25519 verify), so per-call cost is
  negligible. A separate transition-notification path (2c) can still watch for state changes.
- `core.HasLicensedFeature` is the one gate 2c wires into commercial-feature call sites; the
  fail-safe semantics live entirely in `Evaluate`, so call sites stay trivial.
- Issuing real licenses is an operational step gated on embedding the production license
  public key (and keeping its private key offline), mirroring the update-signing key.
  Signing today is done with `scripts/airgap-proof/airgapkit license-issue` (test keys only);
  a production signing tool is planned (no date).
- Maps onto the compliance posture as an entitlement/record control once Phase 2b surfaces
  license state in the dashboard + audit log.

**Amendment (decision, 2026-12-25): `deployment_id` is a label for audit and support, not a
copy control.** The value a bound licence is compared with is supplied by the operator of the
host that runs the check: the server reads `license.deployment_id` from its own configuration
(`internal/config/config_license.go:17`, passed to the gate in `server/wire_license.go:47`),
and `keyorix bundle import` takes it from `--deployment-id` (`cli/cmd/bundle.go:103`, used at
`cli/cmd/bundle.go:275`). The token payload is base64 JSON, so the bound id can be read from the
token itself. Anyone who holds a bound licence can therefore make another install accept it by
configuring the same id. `Evaluate` compares the two strings
(`pkg/licenseverify/licenseverify.go:269-277`); that check catches a licence installed on the
wrong deployment by mistake and names the intended deployment in audit and support, and it is
not a control against copying. The code is unchanged. The alternative, an id the server
generates at init and the CLI reads from the server so that it cannot be typed, is recorded as
an input to the licence-engine decision, which is open. Source: FABLE-INFOSEC-SUPPLY-1 F2,
decision D2 (a).

**Amendment (decision, 2026-12-25; landed 2026-12-26): Clock trust.** The server keeps a
recorded clock high-water mark (`system_metadata` key `license_clock_high_water`, #5820; operator
page `docs/operator/licence-clock.md`). How the host clock is trusted against it:

- A host clock more than 24 hours (`ClockMarkSkew`) behind the mark is not trusted for expiry.
  The licence is judged at `max(host clock, mark - 24 h)` (`pkg/licenseverify/licenseverify.go:249`,
  `EvaluateWithClockMark`), with a `WARNING` naming the clock in the status reason and the log.
  That time is never earlier than the host clock, so it can only bring an expiry closer: an
  expired licence stays expired however far the clock is set back, and an in-date licence
  keeps granting. Before this amendment such a clock made every licence `invalid`; one replica
  whose clock ran fast for an hour therefore switched off an in-date licence on every replica
  until all were stopped for `license-clock-reset` (FABLE-INFOSEC-LICENSE-1 F1).
- No time is recorded until it has held: a start step of more than an hour, and the first
  record of a deployment, wait an hour of steady running; a jump while running waits a day
  (`internal/license/clockmark.go:221`). These holds bound when a wrong clock is recorded, not
  how far ahead: a clock wrong for the whole hold is recorded as it is. With the rule above, a
  mark ahead costs an in-date licence only the warning (F2).
- The licence configuration never stops the server: `license.grace_hours` above 2160 (90 days)
  is clamped to 2160 with a `WARNING` (`internal/config/config_license.go:39`), as this ADR's
  fail-safe rule requires (F4).

The mark is in the product's database, so anyone who can write it can lower or delete it
(stated on the operator page); a floor that is not stored there is LICENSE-HARDEN-1. Source:
FABLE-INFOSEC-LICENSE-1 F1, F2, F4, decisions N1 (b) and N3 (b); session LICENSE-CLOCK-FIX-1.

**Amendment (docs correction, 2026-12-17):** the code is in `pkg/trust` and `pkg/licenseverify` (`internal/license` only re-exports it); `keyorix license issue` is no longer in the CLI (`install` and `status` remain), signing today is done with `scripts/airgap-proof/airgapkit` (test keys only), and a production signing tool is planned (no date). Found by TRUST-AUDIT-1; status and decision unchanged.

**Amendment (decision, 2026-12-25; landed 2026-12-30): Licence engine, option B.** The
licence engine stays offline. It has no online activation and no hardware binding, and it is
hardened as follows (session LICENSE-HARDEN-1):

- **Time floor outside the database (F3).** A licence is never judged at a time earlier than
  the build date compiled into the binary that judges it. The build date is the commit date the
  Makefile injects (`internal/version.BuildDate`, and `cli/internal/cliversion.BuildDate`, new),
  not the wall-clock build time, so release builds stay reproducible. A build without it uses
  the toolchain's `vcs.time`; with neither, 2026-10-01 (`clockcheck.MinPlausible`)
  (`licenseverify.BuildTimeFloor`). `keyorix bundle import` also never judges below the signed
  `released_at` of the last import recorded in `--dest`, but only when that record's signature
  verifies (`bundleverify.VerifiedReleasedAt`). The licence is judged at
  `max(host clock, mark - 24 h, floor)` (`licenseverify.EvaluateWithClock`). The rule matches
  the mark's: the floor only brings an expiry closer, an in-date licence keeps granting, and the
  status carries a `WARNING` naming the clock and the floor. A restored backup, a deleted mark
  row or the CLI (which keeps no mark) therefore cannot revive a licence that expired before
  the binary was built (FABLE-INFOSEC-LICENSE-1 F3, probe E-RESTORE-1; FABLE-INFOSEC-SUPPLY-1
  F5). The server verifies no update bundles, so its floor is the build date only.
- **One grace period (F5).** The server's `license.grace_hours`, `license install/status
  --grace-hours` and `bundle import --server-config <server config>` all convert through
  `licenseverify.GraceFromHours` (default 14 days, cap 90 days). Before, `bundle import` used
  a fixed 14 days whatever the server was configured with. From LICENSE-TAILS-1 (2026-12-31)
  `license install` and `license status` take `--server-config` as well, and all three read
  `license.deployment_id` from it when `--deployment-id` is not given. `--grace-hours` with
  `--server-config`, or a `--deployment-id` that differs from the file's, is an error.
- **Licence file re-read (F6).** The server re-reads `license.path` every minute (the
  `license_file` background job) and uses a replaced licence without a restart. A file that
  cannot be read never drops the licence in use. Changed content that is not a valid signed
  licence (a file caught half written) is used only if it reads the same one minute later. The
  bullet above that says the gate evaluates freshly on every call still holds; it now also
  re-reads the file on that timer.
- **Replica agreement (F7).** Each replica records its licence state and the SHA-256 of its
  token in `system_metadata` (`license_fingerprint`). It logs a `WARNING` when a different value
  stays there for two checks in a row. The fingerprint never changes what the licence grants.
- **Signing-key validity ends at the same floor (LICENSE-TAILS-1, 2026-12-31).** A trusted
  key with a last valid day (`keyID=base64@YYYY-MM-DD`) was judged on the host clock alone, so
  a clock set back revived a licence-signing or update-signing key that had run out. The key
  registry now judges a validity end at `max(host clock, floor)` (`trust.KeyRegistry.RaiseTimeFloor`,
  the floor only rises). The floor is the licence's: the server sets the build date on the
  registry its licence gate and licence-file reload verify against; `keyorix bundle verify`
  sets the CLI build date; `keyorix bundle import` sets the later of the CLI build date and the
  verified `released_at` of the last import in `--dest`, before the licence and the bundle are
  verified. A key in date at the floor stays trusted whatever earlier time the clock reads; a
  refusal at the floor says so (`judged at the time floor ...`).

**Rejected: hardware binding.** Binding a licence to a machine fingerprint (MAC address,
disk or board serial, TPM) breaks the deployments this product is for: containers and
Kubernetes pods get new identities at every reschedule, replicas scale, and an air-gapped
site that replaces hardware cannot reach a vendor to re-bind. It would also need the very
online step option B rules out, or a manual re-issue for every change, and it adds no
protection against the limit below.

**Rejected: online activation.** Any check against a vendor service is a phone-home. Buyers
in defence, finance and government reject it, and it is an exfiltration channel. This ADR
already rejects an online check (Alternatives considered); option B keeps that.

**The honest limit.** The source is public (AGPL-3.0). Anyone can rebuild the binary with the
check removed, with their own licence key embedded, or with a later build date. No offline check
can stop that, and none of the measures above claims to. They stop a set-back clock, a
restored database, a mismatched replica, and an operator mistake on an unmodified release
binary. The commercial protection is the licence terms and the signed release channel (only
release builds carry the update-signing key that `bundle import` needs), not the check.
Source: FABLE-INFOSEC-LICENSE-1 F3, F5, F6, F7; FABLE-INFOSEC-SUPPLY-1 F5; decision of
2026-12-25 (option B).
