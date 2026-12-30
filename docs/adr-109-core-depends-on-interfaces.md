# ADR-109: `internal/core` depends on interfaces, not on connectors and backends

**Status:** Implemented (closeout 2026-09-28 — see the Step 6/Step 7 sections and the
"Definition of done" checklist below; all three DoD bullets verified against `#2223`'s
branch tip, not yet merged to `main` as of this closeout — see that section for why this
is still accurate). Implementation is sequenced after the CLI/server split.
**Companion ADR:** `ADR-108 (`docs/adr-108-cli-server-split.md`)` (thin CLI, `keyorix-server admin`, `/system` proxy removal). Neither ADR is a prerequisite for the other. Both are sequenced in (Keyorix planning notes, claude/2026-09-23-refactor-program-plan-cli-server-split.md), where this one is Phase 7, after the split.
**Evidence:** (Keyorix planning notes, claude/2026-09-23-coverage-map-leaf-package-ab-results.md); the coupling section of (Keyorix planning notes, claude/2026-09-22-ssdlc-fuzzing-report-gap-analysis.md).

## Context (measured 2026-09-23)

`internal/core` imports every integration directly. Each one is used in only a handful of core files:

| Integration | Core files importing it | Coverage map of the package alone |
|---|---|---|
| `internal/connect` (Vault, AWS SM, Azure KV, GCP SM) | 2 (connect.go, service.go) | 116,182 B |
| `internal/rotation` (Postgres/MySQL/Azure rotation) | 2 (rotation_executor.go, service.go) | 122,926 B |
| `internal/dynamic` (dynamic-secret backends incl. Kubernetes) | 2 (dynamic_secrets.go, service.go) | 122,932 B |
| `internal/encryption` (KMS SDKs) | 4 | 131,838 B |
| `internal/notary`, `internal/saml`, `internal/delivery`, `internal/license`, `internal/trust` | 1–3 each | 6–30 KB each |

Consequences today:
- **Fuzzing:** core's coverage map is about 480 KB. The same kind of target in a leaf package has 5–34 KB of map, runs 18–40× more inputs per second (indicative), and doesn't stall in minimization.
  - #2001 moved 13 pure targets out of core (`internal/core/rules`, `internal/libconformance`).
  - About 10 targets exercise real core behaviour (OIDC/SSO verification, the PAT lifecycle, operation sequences) and still pay the full cost.
- **Server binary:** 97 MB, including 99 cloud-SDK packages. Every server build ships every SDK, including air-gapped installs that use none of them.
- **Vulnerabilities and SBOM:** govulncheck and CRA SBOMs list every SDK for every deployment. A CVE in an unused cloud SDK becomes an "affected" line in a customer's scanner.

Already done:
- **D0 (#2004, merged):** `internal/config` no longer imports `internal/connect`, and `i18n.Initialize` takes a narrow interface. config dropped from 123,619 to 22,632 B and i18n from 123,734 to 14,250 B; a guard test (`TestI18nAndConfigStayLight`) keeps it that way.
- **Leaf packages (#2001, merged).**

The CLI/server split removes the SDKs from the *client*. This ADR is about the *server* and core itself.

## Decision (proposed)

1. **Core depends only on small interfaces** for what it actually calls. There is one interface per integration, defined in core (or `internal/core/ports`) and modelled on the existing `storage.Storage` seam:
   - `ConnectorResolver`
   - `RotationExecutor`
   - `DynamicBackendFactory`
   - the encryption/KMS provider
   - `TimestampNotary`
   - `SAMLServiceProvider`
2. **The implementations are wired in `main`** (`server/main.go`) and passed to `NewKeyorixCore` as options.
   - A nil implementation means the feature is unavailable. The error says so clearly and **never fails open**.
   - At startup, the server checks that every feature enabled in its config has an implementation wired. A missing one stops boot, which is the ADR-082 fail-closed shape.
3. **Lean builds:** build tags group the implementations (for example `nocloud` drops the AWS/Azure/GCP connectors and KMS SDKs), which gives a supported air-gapped or lean server build rather than a fork.
4. **Guards, added with each step:**
   - a dependency test that fails if `internal/core` (production files) imports an integration package again;
   - a wiring test that the default server registers all implementations;
   - for lean builds, a test that each build tag set actually builds and that enabling a feature whose implementation was compiled out fails at startup;
   - an SBOM/dependency-count diff per build in CI.

## Order of work (one PR per step, each measured with the runner's map-size table)

1. `notary` and `saml`, the smallest (few call sites), to prove the pattern.
2. `rotation`.
3. `dynamic`.
4. `connect`, the largest surface.
5. The encryption/KMS provider. This is the most security-sensitive, so it gets an adversarial review.
6. Build tags, the lean/air-gapped build in CI, and the SBOM diff.
7. Move the remaining core fuzz targets that core's lighter map now allows, carrying their corpus with them. **Measured 2026-09-28 (Session C) — see the "Step 7" section below: zero targets qualified for an immediate move; the blocker is a production-code move, handed off to Session A.**

## Consequences

- **Fuzzing:** core's map should fall well below 480 KB, which speeds up every remaining core, HTTP and fault-ops target. Every step is measured; nothing is assumed.
- **Air-gapped positioning:** a lean server build with a short SBOM becomes a packaging decision instead of a fork.
- **Cost:** it touches `NewKeyorixCore` and every test helper that builds a core. Doing it *after* the CLI split avoids also rewiring the old CLI (45 files import core), which the split deletes.
- **Risk:** a feature silently missing because its wiring was left out. The startup check and the wiring test make that fail at boot instead.

## Definition of done

- [x] `go list -deps ./internal/core` (production) contains no cloud SDK and no integration
      package. Machine-checked by `internal/core/dependency_guard_test.go`'s
      `TestCoreIntegrationDepsAllowlistIsEmpty`/`TestCoreIntegrationDepsMatchADR109Allowlist`
      (Step 5, extended to delivery/license by B5/#2223 — see Step 6 section).
- [x] A lean build exists in CI with a published SBOM diff. `release-dry-run.yml`'s
      full-vs-air-gapped SBOM/dependency-count diff (B4/#2221) — see Step 6 section.
- [x] Core's coverage map and the server's binary size are reported before and after in the
      program plan's measurement point M4 — see the Step 0-5 table, Step 6's full-vs-air-gapped
      binary-size table, and Step 7's fresh coverage-map baseline.

## Decisions on the open questions (Andrei, 2026-09-23)

1. **A lean build is a supported edition, not a price tier (yet).**
   - It ships as its own artifact, for example "Keyorix Air-Gapped Edition": no AWS/Azure/GCP code, and its own published SBOM.
   - Same price as the full build.
   - Pricing is decided after customer discovery. "Does a cloud-free build with a short SBOM matter to you?" goes into the discovery question list for the 10 customer conversations.
2. **Build-tag granularity: per integration underneath, named profiles on top.**
   - Tags per integration: `noaws`, `noazure`, `nogcp`, `novault`, `nok8s`.
   - Officially supported profiles: **full** and **air-gapped** (no cloud connectors) only. They are defined in the Makefile/goreleaser, and CI builds, tests and publishes an SBOM for each.
   - Other tag combinations compile but are not supported, which keeps the test matrix at two profiles.

## M4 measurements

Measured on `main` before any ADR-109 step, on this checkout's commit at the time of Step 0.
Methodology: `scripts/fuzzing/mapsize_of_bin.sh` (a repo-local reproduction of the rig's
`mapsize_of_bin`, validated against this ADR's own stated baseline before being trusted — see
that script's header comment), `go build -trimpath` for `GOOS=linux GOARCH=amd64`, and
`go list -deps ./internal/core` (production files only).

| Metric | Baseline (Step 0) | Step 1 (notary + saml) | Step 2 (+ rotation) | Step 3 (+ dynamic) | Step 4 (+ connect) | Step 5 (+ encryption) |
|---|---|---|---|---|---|---|
| `internal/core` coverage map (`FuzzCoreOperationSequence`) | 486,874 B (~475 KiB) — matches this ADR's Context-section figure of "about 480 KB" | 485,107 B (~473.7 KiB); **−1,767 B (−0.36%)** | 485,109 B (~473.7 KiB); flat vs. step 1 (+2 B, noise) | 485,115 B (~473.7 KiB); flat vs. step 2 (+6 B, noise) | 485,114 B (~473.7 KiB); flat vs. step 3 (−1 B, noise) | 486,254 B (~474.9 KiB); **+1,140 B vs. step 4** — NOT noise, see note below |
| `keyorix-server` binary, `linux/amd64`, `-trimpath` | 100,937,259 B (~96.3 MiB) | 100,989,425 B (~96.3 MiB); flat (build noise, +0.05%) | 100,989,278 B (~96.3 MiB); flat vs. step 1 (−147 B, noise) | 100,994,799 B (~96.3 MiB); flat vs. step 2 (+5,521 B, noise) | 100,989,091 B (~96.3 MiB); flat vs. step 3 (−5,708 B, noise) | 100,985,643 B (~96.3 MiB); flat vs. step 4 (−3,448 B, noise) |
| `go list -deps ./internal/core` total | 872 packages | 859 packages; **−13** | 853 packages; **−6** | 753 packages; **−100** | 746 packages; **−7** | 357 packages; **−389** |
| ...of which cloud SDK packages (aws/azure/gcp/vault) | 131 (64 `aws-sdk-go-v2`, 33 `azure-sdk-for-go`, 34 `cloud.google.com/go`, 0 `hashicorp/vault/api` — Connect's Vault backend has no official SDK dependency today) | 131, unchanged — notary and saml carry no cloud SDK | 128; **−3** — `internal/rotation`'s `awsiam.go`/`azure.go`/`gcpsa.go` each pull one cloud SDK into core's graph today, gone once rotation is behind `ports` | 128, unchanged — see note below | 121 (58 `aws-sdk-go-v2`, 32 `azure-sdk-for-go`, 31 `cloud.google.com/go`, 0 `hashicorp/vault/api`); **−7** — the first step where the *total* package drop (7) equals the cloud-SDK drop (7) exactly: `internal/connect`'s own non-SDK code (manager, ref-matching, the four connector constructors' non-SDK glue) added nothing to core's graph beyond what `connect`+`connecttypes` already contributed pre-step-4, so every package this step actually removed was an AWS/Azure/GCP SDK leaf | **0** — **−121, ALL remaining cloud SDK packages gone.** `internal/encryption`'s KMS-provider layer (`crypto.KeyProvider` implementations for AWS KMS/Azure Key Vault/GCP KMS) was the single largest concentration of cloud-SDK weight in core's graph; removing `internal/encryption` itself (not just its own direct SDK imports) also drops every SDK package `internal/connect`/`internal/dynamic` were ALSO sharing with it (step 3/4's own notes on why their cloud-SDK counts didn't move independently) |
| ...of which the 6 ADR-109 integration packages | `connect` (+ `connecttypes`, which stays), `rotation`, `dynamic`, `encryption`, `notary`, `saml` — all present, tracked exactly by `internal/core/dependency_guard_test.go`'s `coreIntegrationDeps` allowlist | `connect` (+ `connecttypes`), `rotation`, `dynamic`, `encryption` — notary and saml removed from the allowlist and confirmed absent from `go list -deps` | `connect` (+ `connecttypes`), `dynamic`, `encryption` — rotation removed too, confirmed absent | `connect` (+ `connecttypes`), `encryption` — dynamic removed too, confirmed absent | `encryption` only — connect removed too, confirmed absent; `connecttypes` (the carve-out, no SDK dependency) still appears in `go list -deps`, now reached only via `encryption` → `internal/config` → `internal/connect/connecttypes` (not tracked by the allowlist — see its own doc comment) rather than via `internal/connect` itself, which no longer appears at all | **none — `coreIntegrationDeps` is empty**, machine-asserted by `TestCoreIntegrationDepsAllowlistIsEmpty`; `internal/config` and, with it, `connecttypes` also disappear from `go list -deps` entirely (their only path in was via `encryption`) — the connecttypes carve-out in `dependency_guard_test.go`'s doc comment is now dormant, not deleted, in case a future core file reaches it by some other path |

Step 0 itself does not change any of these numbers — it adds `internal/core/ports` (the target
interface shapes, unwired) and the two dependency-guard tests (`internal/core`'s allowlist,
`internal/core/ports`'s own must-stay-free guard) without moving any existing import.

**Step 1** swaps `internal/core`'s direct use of `internal/notary` (`checkpointNotary
notary.Notary`, and the free function `notary.VerifyReceipt`) and `internal/saml`
(`SSOProvider.SAML SAMLAuthn`, whose `ParseResponse` returned `*saml.AssertionInfo`) for
`ports.TimestampNotary` + the new `ports.VerifyReceiptFunc`, and `ports.SAMLServiceProvider` +
`ports.SAMLAssertion`, respectively. `internal/notary.Receipt` and `internal/saml.AssertionInfo`
become type aliases of their `ports` equivalents, so `*notary.RFC3161` and `*saml.Provider`
satisfy the new interfaces directly with no adapter, and every existing caller/test that
constructed or matched on the old concrete types keeps compiling unchanged. Both are wired from
one new call site, `server/main.go`'s `DefaultIntegrations` (replacing two previously-separate,
non-adjacent inline blocks) — the single wiring point later steps (rotation, dynamic, connect)
extend, and the CLI/server split's server-mode core builder calls once these two integrations
matter there too. `checkpointAnchorVerify` is wired by the same setter as its trust roots
(`SetCheckpointAnchorRoots(roots, verify)`), since the two are only ever meaningful together;
`CheckpointAnchorVerifiable()` now requires both, and a call with an anchor recorded but no
verifier wired fails closed exactly as a missing trust root already did.

The coverage-map and binary-size deltas are both small, and that is expected, not a shortfall:
notary and saml are two of the smallest integrations (context table: "6–30 KB each" in isolation,
versus 116–132 KB each for connect/rotation/dynamic/encryption), and `server/main.go` still wires
the real `internal/notary`/`internal/saml` implementations for a full-featured server — a build
still includes them, so the server binary is unaffected until the lean/air-gapped build (step 6)
actually drops them via build tags. What step 1 proves is the *pattern* and the *dependency-count*
guarantee: `internal/core`'s production import graph dropped by exactly the 13 packages
notary+saml (and their third-party deps: `digitorus/pkcs7`, `digitorus/timestamp`,
`crewjam/saml`, `goxmldsig`, `mattermost/xml-roundtrip-validator`, transitively) pulled in, caught
exactly by `dependency_guard_test.go`'s exact-match allowlist shrink.

**Step 2** swaps `internal/core`'s direct use of `internal/rotation` for
`ports.RotationExecutorResolver` (`rotationManager`, `SetRotationManager`) and
`ports.RotationPartialError` (the `errors.As` check in `rotateOneSecret`/`RotateSecretOnDemand`).
Unlike step 1, `internal/rotation.Executor` and `internal/rotation.GeneratingExecutor` are
themselves *interfaces*, not structs — Go allows aliasing an interface type exactly like a struct
(`type Executor = ports.RotationExecutor`), so `*rotation.Manager`'s existing `Get`/`Names`
methods (whose signatures name `Executor`, not `ports.RotationExecutor`) satisfy
`ports.RotationExecutorResolver` after the alias with no changes to `Manager` itself, and every
concrete executor (Postgres/MySQL/Mongo/Redis/AWS-IAM/GCP-SA/Azure-App) keeps satisfying both
names identically. `internal/core/rotation_executor.go`'s own `exec.(rotation.GeneratingExecutor)`
type assertion becomes `exec.(ports.GeneratingRotationExecutor)` directly — a type assertion
targets any interface with a compatible method set, so this needed no alias, just a qualifier
swap. `PartialRotationError` is a struct with two methods (`Error`/`Unwrap`), so — same as step
1's `NotaryReceipt`/`SAMLAssertion` — it aliases the other way: `ports.RotationPartialError` is
the canonical declaration (methods included, since a type alias cannot carry methods of its own),
and `internal/rotation.PartialRotationError` becomes a bare alias of it; every `&PartialRotationError{...}`
literal already in `awsiam.go`/`azure.go`/`gcpsa.go` keeps compiling unchanged. All of
`internal/core`'s existing rotation tests (`rotation_executor_test.go`,
`rotation_executor_deps_test.go`, `rotation_executor_registry_exhaustiveness_test.go`,
`rotation_orchestrator_lock_test.go`, `rotation_dryrun_test.go`) needed zero edits — none of them
construct a bare `rotation.Executor`/`rotation.PartialRotationError` value in a way an alias
doesn't cover transparently. Rotation-executor wiring (previously a large standalone block deep in
`server/main.go`, well after the notary/SSO wiring) moves into `DefaultIntegrations` as
`wireBackendRotation`, the third component alongside `wireCheckpointNotary`/`wireHumanSSO`.

The map and binary deltas are flat again, for the same reason as step 1: `server/main.go` still
wires the real backend executors for a full server. The dependency count, however, moves by more
than step 1's non-cloud packages did — rotation is the first integration in this ADR whose direct
core-facing package itself has zero cloud SDK code (`rotation.go` only pulls in `fmt`/`regexp`/
`strings`) but whose SIBLING files in the same package (`awsiam.go`, `azure.go`, `gcpsa.go`) do,
one cloud SDK each — so `internal/core`'s cloud-SDK dependency count drops for the first time in
this ADR (131 → 128), ahead of the two steps (connect, encryption) expected to move it the most.

**Step 3** swaps `internal/core`'s direct use of `internal/dynamic` for `ports.DynamicBackendFactory`
(`dynamicEngineFactory`, `SetDynamicEngineFactory`), `ports.DynamicBackendEngine`
(`cleanupOrphanedRole`'s `engine` parameter), and `ports.SanitizeErrorMessage`/`ports.RedactSensitive`
(the free-function error-redaction helpers `RevokeLease` calls before logging a backend error).
`internal/dynamic.CredentialEngine` and `internal/dynamic.Credential` are themselves aliased to
their `ports` equivalents (an interface and a struct respectively — the same two shapes step 1/2
already covered), so every backend engine's `Issue`/`Revoke`/`Renew` implementation satisfies
`ports.DynamicBackendEngine` with no adapter. `ports.DynamicBackendEngine` gained one method,
`RevokeInvalidatesCredential`, that Step 0's original draft had missed relative to
`internal/dynamic.CredentialEngine`'s actual current shape — found by cross-checking the two side
by side before aliasing, not by a build failure (a missing interface method doesn't fail to build
until something tries to satisfy the narrower interface; it would have surfaced as a silent
capability gap instead). `ports.DynamicBackendFactory` itself is a plain function type, not an
interface with an `Engine` method — Step 0's original draft used an interface, but the shape
`internal/core.dynamicEngineFactory` actually holds (and always held) is a bare closure
(`func(string) (dynamic.CredentialEngine, error)`), the same pattern `ports.VerifyReceiptFunc`
already established in step 1; revised here rather than adapted around, since nothing was wired
against the original interface shape yet. `SanitizeErrorMessage`/`RedactSensitive`'s
implementation moves to `ports` outright (not just aliased) since it is a small, pure,
stdlib-only text filter (`regexp`/`strings`, no third-party or cloud dependency) that `internal/core`
calls directly — `internal/dynamic`'s own `redact.go` becomes a two-line re-export so its existing
callers (`server/http/handlers/dynamic_secrets.go`, `internal/dynamic`'s own
`log_redaction_guard_test.go`, which recognizes the call by method name only, not by package
qualifier) keep working unchanged.

Unlike steps 1/2, `internal/core.dynamicEngine`'s pre-ADR-109 behavior fell back to calling
`dynamic.New` directly whenever no factory was wired (`SetDynamicEngineFactory` is test-only in
today's codebase — no production caller had ever used it) — so removing the fallback is a real,
intentional behavior change, not just an import swap: a `*KeyorixCore` built without going through
`server/main.go`'s `DefaultIntegrations` now fails closed with "dynamic secrets are unavailable: no
engine factory configured" instead of silently working. `wireDynamicSecrets` (`DefaultIntegrations`'s
fourth component) always wires the real `dynamic.New`-backed factory unconditionally — there is no
top-level "dynamic secrets enabled" config flag to gate it on (each `DynamicSecretConfig` opts a
project into a specific backend individually) — mirroring the removed fallback's own
unconditional behavior exactly. A new test, `TestDynamicSecrets_NoFactoryConfigured_FailsClosed`,
pins the fail-closed behavior directly (ADR-109's "never fails open" is now machine-checked, not
just asserted). This changed behavior surfaced immediately in existing tests: four handler-package
test helpers (`server/http/handlers/handlers_s8_test.go`'s `freshCoreS8`,
`handlers_s11_test.go`'s `freshCoreS11`, `handlers_s12_test.go`'s `freshCoreS12WithAdmin`) built a
bare `*KeyorixCore` directly and relied on the old implicit fallback reaching a real (if
unreachable-in-tests) backend; each now wires the same factory `wireDynamicSecrets` uses,
explicitly, at the helper level.

The dependency-count drop here is far larger than steps 1/2's — 100 packages, not roughly a
dozen — because `internal/dynamic`'s MongoDB, Redis, and Kubernetes backends each pull in a large
driver dependency tree of their own (`go.mongodb.org/mongo-driver`, `go-redis`, and especially
`k8s.io/client-go` — client-go alone is one of the largest dependency trees in the Go ecosystem),
none of which any other integration `internal/core` still imports shares. The cloud-SDK-specific
count, by contrast, stayed flat (128 → 128): `internal/dynamic`'s AWS-STS/Azure/GCP backends draw
on the same underlying SDK packages `internal/connect` and `internal/encryption` (not yet
decoupled) already pull into core's graph, so removing dynamic's own copies of those references
doesn't shrink the *distinct*-package count — the cloud-SDK number will move only once connect and
encryption themselves move behind `ports`. Steps 4–5 each report a new column here as they land.

**Step 4** swaps `internal/core`'s direct use of `internal/connect` for `ports.ConnectorResolver`
(`connectManager`, `SetConnectManager`) and `ports.RefHasDotSegment`/`ports.RefWithinPrefix` (the
traversal-guard/prefix-match helpers `refMatches` calls for ADR-045 per-reference RBAC).
`internal/connect.Connector` becomes a type alias of `ports.Connector` — the same struct/interface
aliasing pattern steps 1–3 already established, here applied to an interface with three methods
(`Name`/`Type`/`GetSecret`) rather than the struct aliases steps 1 and 3 used — so every existing
connector implementation (`awssm.go`, `azurekv.go`, `gcpsm.go`, `vault.go`) satisfies
`ports.ConnectorResolver`'s element type with no adapter, and `*connect.Manager`'s existing
`Get`/`Names` methods (whose signatures name `Connector`, not `ports.Connector`) satisfy
`ports.ConnectorResolver` directly after the alias, mirroring `internal/rotation.Executor`'s own
alias of `ports.RotationExecutor` (step 2) rather than `RotationPartialError`'s struct-aliased-the-
other-way shape (steps 1/3) — the choice depends on which side already declares the canonical
shape, not on a fixed convention. `ports.RefHasDotSegment`/`ports.RefWithinPrefix` move to `ports`
outright (not just aliased), same as step 3's `SanitizeErrorMessage`/`RedactSensitive` — small,
pure, stdlib-only text/path logic — with `internal/connect/connect.go`'s own
`RefHasDotSegment`/`RefWithinPrefix`/`refWithinPrefix` becoming two-line re-exports so existing
callers (`prefixAllowed`, and this package's own tests, which call the unexported
`refWithinPrefix` directly by name) keep working unchanged.

Unlike steps 1–3, connect's wiring was not already isolated behind its own `wireXxx` helper before
this step — the ~120-line connector-construction switch, ownership resolution, and boot-time drift
check lived inline inside `initializeCoreService`, running *after* `DefaultIntegrations`'s call
site rather than through it. This step extracts that block verbatim into `wireConnect`
(`server/main.go`), called from `DefaultIntegrations` alongside `wireCheckpointNotary`/
`wireHumanSSO`/`wireBackendRotation`/`wireDynamicSecrets` — the "later step only has one wiring
call site to extend" `DefaultIntegrations` doc comment (steps 1–3) is now true in practice, not
just in the comment. `wireConnect` still calls `log.Fatalf` for the same boot-time
misconfigurations the original inline block already treated as fatal (ADR-082: an unrecognized
connector type, a `gcp-secret-manager` connector missing `project_id`, an ownership-resolution
failure, or a manager/ownership key-set mismatch) — an intentional divergence from
`wireCheckpointNotary`'s `error`-returning shape, since `DefaultIntegrations` propagating an error
here would only convert an already-fatal `log.Fatalf` into a different fatal exit path, with no
behavior change to preserve. `wireConnect` depends on `coreService.Storage()` (for
`resolveConnectorOwnership`/`warnConnectConfigDrift`), which `core.NewKeyorixCore(store)` sets well
before `DefaultIntegrations` is ever called — folding this wiring into `DefaultIntegrations` moves
it earlier in boot (before notification-channel wiring, previously after) with no dependency on
anything wired in between.

This is the step the ADR's own "Order of work" called "the largest surface" (four connector
backends: AWS Secrets Manager, Azure Key Vault, GCP Secret Manager, Vault), and it is also the
first step where the *dependency-count* drop (7) exactly equals the *cloud-SDK* drop (7) — see the
table cell above for why: `internal/connect`'s own code contributed nothing to core's graph beyond
what `dynamic`/`encryption` already pulled in from the same cloud SDKs, so every package this step
actually removed was an SDK leaf, not glue code. The map-size and binary-size deltas stay flat for
the same reason steps 1–3's did: `server/main.go` still wires the real `internal/connect`
implementation unconditionally when `connect.enabled` is configured, so a full server build is
unaffected until the lean/air-gapped build (step 6) drops it via build tags.

**Step 5** swaps `internal/core`'s direct use of `internal/encryption` for `ports.EncryptionProvider`
(`secretValueEncryptor`/`authEncryptor`, `SetSecretValueEncryptor`/`SetAuthEncryptor`) and
`ports.SecretAAD`/`ports.MFASecretAAD`/`ports.DynamicSecretConfigAAD`/`ports.DynamicSecretLeaseAAD`
(the AAD-construction helpers `secret_value_crypto.go`/`mfa.go`/`dynamic_secrets.go` call before
every encrypt/decrypt). Unlike every prior step, `*internal/encryption.Service` needs **no type
alias** to satisfy `EncryptionProvider`: its four methods (`IsEnabled`/`IsInitialized`/
`EncryptSecretWithAAD`/`DecryptSecretWithAAD`) already have the exact signatures
`ports.EncryptionProvider` declares (they were written before ADR-109 and just happen to match), so
Go's structural interface satisfaction covers it with zero changes to `internal/encryption` beyond
the AAD helpers below — the first step where the integration package itself needed no edit for the
core-facing type, only for the free functions. `SecretAAD`/`MFASecretAAD`/
`DynamicSecretConfigAAD`/`DynamicSecretLeaseAAD` move to `ports` outright (small, pure, stdlib-only
`fmt.Sprintf` formatting — the same treatment step 3/4 gave `RedactSensitive`/`RefHasDotSegment`),
with `internal/encryption/encryption.go`'s own copies becoming two-line re-exports so existing
callers (this package's own tests, `server/http`) keep working unchanged. `APITokenAAD`/
`PasswordResetTokenAAD` (the same file's other two AAD helpers) are untouched — `internal/core`
never called them; they exist for `server/http`'s PAT/password-reset flows, outside this ADR's
scope.
(`APITokenAAD` was later removed with the legacy service-account tables, #2541, ADR-113.)

`internal/encryption`'s own wiring call site (`SetSecretValueEncryptor(encSvc)`/
`SetAuthEncryptor(encSvc)`, `server/main.go`'s `initializeCoreService`) was deliberately **not**
folded into `DefaultIntegrations`, unlike connect's extraction in step 4 — see
`DefaultIntegrations`'s own doc comment for the full reasoning: encryption's initialization feeds
the audit-checkpoint and evidence-pack signing keys, both derived and wired immediately after it
and strictly before `DefaultIntegrations` is ever called, so moving it would either reorder that
dependency or require threading derived key material back out of `DefaultIntegrations` — extra
surgery ADR-109's actual target (internal/core's import graph) does not need. The ADR's own
"Definition of done" bullet ("`go list -deps ./internal/core` (production) contains no cloud SDK
and no integration package") is now literally true, and machine-checked twice over: `go list -deps`
itself shows zero cloud-SDK packages and zero of the six ADR-109 integration packages, and
`dependency_guard_test.go`'s new `TestCoreIntegrationDepsAllowlistIsEmpty` asserts
`coreIntegrationDeps` is empty directly, rather than leaving "empty" as something a reader has to
infer from the map literal having no entries.

The dependency-count drop here (389 packages, `go list -deps` 746 → 357) dwarfs every prior step,
including step 3's 100-package drop from `internal/dynamic`'s MongoDB/Redis/client-go trees:
`internal/encryption`'s KMS-provider layer (`crypto.KeyProvider` implementations backing AWS KMS,
Azure Key Vault, and GCP KMS) is the single largest concentration of cloud-SDK weight anywhere in
core's graph, and removing `internal/encryption` itself also drops every SDK package `internal/
connect` and `internal/dynamic` were sharing with it rather than owning independently (steps 3/4's
own notes on why *their* cloud-SDK counts stayed flat) — this step is where that shared weight
actually leaves the graph. `internal/config` (and, through it, `internal/connect/connecttypes`,
the carve-out `dependency_guard_test.go` has tracked since step 0) also disappear from `go list
-deps` entirely: `internal/encryption` was their only path into core's production graph, confirmed
by the same `go list -deps` run this step's own table row is built from.

The map-size delta (+1,140 B) is the first one in this ADR that is **not** noise, and reporting it
as flat would be the wrong call: steps 1–4's near-zero map deltas were never actually caused by
"nothing changed" — `FuzzCoreOperationSequence`'s test binary links whichever packages `internal/
core`'s _test.go files import for realistic fixtures (`mfa_test.go`/`secret_value_crypto_test.go`/
`dynamic_secrets_test.go`/`catalog_delete_project_test.go` all construct a real
`encryption.NewService` today, exactly as steps 1–4's own test fixtures kept constructing their
real integrations), so `internal/encryption` and its cloud-SDK weight stay part of the *test*
binary's build graph regardless of what the *production* files import — the 389-package,
121-cloud-SDK drop above is real and machine-verified, but it is a production-graph fact this
particular fuzz-map measurement was never sensitive to, in this step or any prior one. What
actually moved the map this time is that `ports.go` itself gained five real functions with real
branches (`RefHasDotSegment`'s loop, `RefWithinPrefix`'s three-way branch, the four `fmt.Sprintf`
AAD builders) across steps 4 and 5 combined — `ports` is part of `internal/core`'s own build graph,
so its own coverage instrumentation grows the map exactly as much as any other in-graph package's
would. The binary-size delta (−3,448 B) stays flat for the same reason steps 1–4's did:
`server/main.go` still wires the real `internal/encryption` implementation unconditionally, so a
full server build is unaffected until the lean/air-gapped build (step 6) drops the cloud KMS
providers via build tags.

## Step 6 (Session B, 2026-09-27/28): build tags, the air-gapped build, CI, and the SBOM diff

Five stacked PRs (`adr109-airgap-b1` through `b4`, #2218→#2219→#2220→#2221, plus the "last
decoupling" follow-up #2223 that finishes the zero-integration-imports DoD bullet above): fail-closed
startup tests per `no<x>` build tag (B1/#2218), the `noaws,noazure,nogcp` air-gapped profile plus
`scripts/airgap-dependency-guard.sh` (B2/#2219), release cross-compilation + a
`keyorix-server-airgap` image replacing the old, materially-narrower `-tags lean` build (B3/#2220),
and wiring both into `release-dry-run.yml` with a full-vs-air-gapped SBOM/dependency-count diff
posted to the job summary (B4/#2221). As of this closeout none of #2218–#2223 have merged to `main`
yet (this document's own PR is stacked on #2223's branch, per SESSION-D's STACK-DON'T-WAIT rule) —
the measurements below are what that stack produces once it lands, not a "will produce" estimate.

**Measured (full vs. air-gapped, `go build -trimpath -s -w`, `linux/amd64`):**

| Metric | Full | Air-gapped (`-tags noaws,noazure,nogcp`) |
|---|---|---|
| `go list -deps ./server`, total packages | 999 | 662 |
| ...of which aws-sdk-go-v2 / azure-sdk-for-go / cloud.google.com | 145 | **0** |
| ...of which hashicorp/vault, k8s.io/client-go (no exclusion tag for either — Vault has no official Go SDK; the k8s dynamic-secrets backend is hand-rolled REST, not client-go) | 0 / 0 | 0 / 0 (unchanged — nothing to exclude) |
| Binary size | 67.8 MB | **46.0 MB** |

The full-build 67.8 MB figure matches this ADR's own Context-section baseline (97 MB) once the same
`-s -w` symbol/debug stripping is applied — the earlier M4 table above (Step 0-5) measured
`-trimpath` alone (no `-s -w`), which is why that table's ~96.3 MiB and this section's 67.8 MB are
different numbers for the same underlying full build, not a discrepancy. For comparison, the
pre-existing `-tags lean` build (kept in source, removed only from the release/publish surface by
B3/#2220) only ever excluded `rotation`'s AWS-IAM backend plus the evidence-sink/object-store
connectors — 131 cloud-SDK packages remained per Session B's 2026-09-27 measurement — "not
meaningfully cloud-free," unlike the new air-gapped profile's complete 145→0 exclusion.

`scripts/airgap-dependency-guard.sh` (wired into CI by B4/#2221's `release-dry-run.yml` extension)
fails the build if any of the three forbidden SDK prefixes appears in the air-gapped profile's
`go list -deps ./server` output — red-proofed against a real forbidden import
(`golang.org/x/sync`, chosen only as a stand-in dependency to trip the detector) before being
trusted, not just asserted to work.

This closes the ADR's Definition of Done in full: `go list -deps ./internal/core` has zero cloud
SDK / integration packages (Step 5, machine-checked by `TestCoreIntegrationDepsAllowlistIsEmpty`,
extended to also cover delivery/license by B5/#2223 — see that step's own dependency_guard_test.go
entry); a lean (air-gapped) build exists with a CI-published SBOM diff (B2-B4 above); and both
core's coverage map (Step 5/Step 7 below) and the server's binary size (this section) are reported
before/after at M4.

Two more PRs extend this track beyond the DoD itself, stacked after B5/#2223 (not yet in this
closeout's own branch, so not re-verified here): **B6/#2226** adds SLSA build provenance
(`actions/attest-build-provenance`) to every release binary and image, including both server
variants; **B7** validates the air-gapped runbook end-to-end. Neither changes the numbers above.

## Step 7 (Session C, 2026-09-28): measured, nothing was move-eligible

Step 6 (build tags / lean build) has not landed yet — step 7 was assigned independently of it
(Session C's fuzzing-infrastructure track, not the ADR-109 track), and the two don't block each
other: step 7 is about which fuzz *targets* build against core's package, not about which cloud
SDKs a *production* build links.

**Precondition re-verified, not assumed:** `grep -rlE "aws-sdk-go|azure-sdk-for-go|cloud\.google\.com"
internal/core/*.go` returns zero matches — step 5's "no cloud SDK in core" claim still holds.

**Coverage-map measurement** (`scripts/fuzzing/mapsize_of_bin.sh ./internal/core
FuzzCoreOperationSequence`, same methodology as every prior step): **480,683 B** (~469.4 KiB) as
of this measurement. This is **not a clean delta against step 5's 486,254 B** the way steps
1–5 were against each other — `internal/core` has gained multiple new `_test.go` fixtures and
Fuzz targets since step 5 (`FuzzUpgradeMigration`, `FuzzClockJumpNeverAuthorizesExpired`,
`FuzzOIDCIDTokenSingleConstraintViolation`, `FuzzSSOIDTokenSingleConstraintViolation` among them),
each contributing its own coverage counters to the same shared map regardless of ADR-109's own
work — so this number is recorded as a **fresh baseline for whatever step 7's own successor
measures against**, not evidence that ~5,500 B left the map because of anything this step did.

**The move: every `internal/core`-package Fuzz target was checked against the "already outside
core, move now" test the item's own text sets — and none of them pass it.**

`scripts/fuzzing/targets.d/` names "22 Fuzz targets still in `internal/core`", but 9 of those 22
have package `internal/core/rules` — a genuinely separate Go package, already moved out of `core`
by an earlier change (#2001), confirmed by `grep -rlE "keyorixhq/keyorix/internal/core\"" internal/core/rules/*.go`
returning zero matches (no production file in `rules` imports `core` at all). Their own fuzz
binaries never link core's graph regardless of this step — there is nothing to move, and the
"22" count is the union of two already-resolved sets, not 22 live candidates.

That leaves the 13 targets whose package really is `internal/core`:

| Target | What it fuzzes | Verdict |
|---|---|---|
| `FuzzCoreOperationSequence` | `NewKeyorixCore` + real storage, full grant/revoke/read model | **Stays** — real core state |
| `FuzzClockJumpNeverAuthorizesExpired` | `NewKeyorixCore`, `SetClockForTesting` | **Stays** — real core state |
| `FuzzPATValidateLifecycle` | `NewKeyorixCore`, real storage-backed PAT lifecycle | **Stays** — real core state, by its own doc comment |
| `FuzzVerifyIDToken` | `c.verifyIDToken(...)`, a `*KeyorixCore` method | **Stays** — real core method |
| `FuzzVerifyIDTokenClaims` | `c.verifyIDToken(...)` | **Stays** — real core method |
| `TestUpgradeMigration` (was `FuzzUpgradeMigration`) | `storage.NewStorageFactory().CreateStorage` + `NewKeyorixCore`, the real production migration path | **Stays** — by design, exercises the real startup path |
| `FuzzOIDCIDTokenSingleConstraintViolation` | `c.SetClockForTesting` + core verify path | **Stays** — real core state |
| `FuzzSSOIDTokenSingleConstraintViolation` | same file, core clock | **Stays** — real core state |
| `FuzzOIDCVerifierVerify` | `core.NewOIDCVerifier(...)` — a standalone struct with no `KeyorixCore` reference, but declared in `internal/core/oidc.go` (`package core`) | **HANDOFF** — architecturally pure, but its own type is still physically resident in `core`; this item's own instruction is "move only those whose code is ALREADY outside core," and `oidc.go`'s `package core` line means it isn't, yet |
| `FuzzOIDCVerifierClaims` | same `NewOIDCVerifier` | **HANDOFF** — same as above |
| `FuzzPATRestrictionAllows` | `PATRestriction.Allows(...)` — a pure struct/method, no core state, but `PATRestriction` is declared in `internal/core/authz.go` (`package core`) | **HANDOFF** — same shape as the OIDC pair |
| `FuzzAdminDSNHostSSRFGuard` | `validateAdminDSNHost(dsn)` — unexported, pure string/DSN parse, `internal/core/dynamic_secrets.go` (`package core`) | **HANDOFF** — same shape, and shares its blocker with the next row |
| `FuzzSSRFGuardDifferential` | `validateAdminDSNHost` (+ `netutil.IsPrivateOrLinkLocal`, already outside core) | **HANDOFF** — identical blocker to `FuzzAdminDSNHostSSRFGuard`; one HANDOFF item covers both. **Done 2026-12-11** (item 3 below): both targets now live in `internal/netutil` |

**Zero targets moved.** Every one of the 13 either genuinely needs live `KeyorixCore`/storage state
(8 targets — moving these would defeat their own purpose, not just be hard), or tests a type/function
that is architecturally pure but still physically declared with `package core` (5 targets across 3
distinct production symbols). The task's own criterion — move code that is *already* outside core —
correctly excludes all 5 of the second group: moving only the `_test.go` file without first moving
`OIDCVerifier`/`PATRestriction`/`validateAdminDSNHost` out of `core` would just make the fuzz test
import `internal/core` from a different package, adding an import rather than removing one.

**HANDOFF for Session A** (production moves, none of which are Session C's to make):

1. **`OIDCVerifier` + `OIDCTrustedIssuer` + `JWKSResolver`** (`internal/core/oidc.go`) → a new
   package (e.g. `internal/oidcverify`, mirroring this ADR's own `ports`-interface pattern). Safe:
   the type's own methods take no `*KeyorixCore` receiver and reference no other `core`-internal
   symbol — confirmed by reading `oidc.go` in full. Unblocks `FuzzOIDCVerifierVerify` and
   `FuzzOIDCVerifierClaims`.
2. **`PATRestriction`** (`internal/core/authz.go`) → a new or existing pure package (e.g.
   `internal/core/rules`, which already holds the sibling PAT scope/CIDR decoders
   `FuzzDecodePATScopes`/`FuzzDecodePATCIDRs` fuzz) — its `Allows` method is pure, no `core` state.
   Unblocks `FuzzPATRestrictionAllows`.
3. **`validateAdminDSNHost`** (`internal/core/dynamic_secrets.go`) → export and move to a pure
   package (e.g. alongside `internal/netutil`, which it already calls into for
   `IsPrivateOrLinkLocal`) — needs to become exported first (`ValidateAdminDSNHost`) since only
   package-`core` code can call it as an unexported symbol today. Unblocks both
   `FuzzAdminDSNHostSSRFGuard` and `FuzzSSRFGuardDifferential`.
   **Done 2026-12-11 (DSN-EGRESS-TAILS-1, SEP S-g1-05):** the guard is
   `netutil.ValidateAdminDSNHosts` / `ValidateAdminDSNSingleHost`
   (`internal/netutil/admindsn_host.go`); core keeps `validateAdminDSNHost` as a
   forwarder that passes it `dsn.ParseDSNHosts`, so `netutil` does not import
   `internal/core/dsn`. Both fuzz targets moved to `internal/netutil`; the
   notification-channel leg of the differential is covered through
   `IsPrivateOrLinkLocal`, pinned by core's `TestChannelDisallowedIPIsPrivateOrLinkLocal`.

No code in `internal/core` was changed to produce this list — it comes entirely from reading the
13 targets' own Setup/Execute bodies and the production symbols they call, per this item's own
"You must NOT edit production code in internal/core" constraint.
