# Secure Development Policy

> **Positioning.** This is a factual account of what actually happens in this
> repository today, not an aspirational policy document. Every claim below
> cites the file, workflow, or live GitHub API response that proves it, and
> every claim is marked **in place** (with evidence) or **planned** (not yet
> true). Where an earlier document overstated something — most notably a
> repeated "no bypass, including for maintainers" claim that turned out not
> to match the live branch-protection ruleset — that correction is recorded
> here and cross-linked from the corrected documents, not quietly dropped.
> Companion documents: [`testing.md`](testing.md) (CI gates and the fuzzing
> programme, in depth), [`threat-model.md`](threat-model.md) and
> [`threat-models/`](threat-models/) (what's defended against),
> [`SECURE-CODING.md`](SECURE-CODING.md) (the coding rules this policy's
> gates exist to enforce).

**Marker convention.** A statement about GitHub-side configuration (the
ruleset, its bypass actors, required checks, CODEOWNERS enforcement) cannot
be proven from the repository tree. Such a statement carries the marker
`[verified by Andrei on <date> (GitHub settings)]` once Andrei has compared it
with the live settings pages; until then the marker reads
`[verified by Andrei on <date> (GitHub settings): PENDING]` and the statement
is a record of what an earlier session read from the API, not a current
fact. Sessions without GitHub admin access never fill in the date.

## Branch protection

**In place, with one gap and one honest caveat — read via the live API, not
assumed** `[verified by Andrei on <date> (GitHub settings): PENDING]`:

```
$ gh api repos/keyorixhq/keyorix/rulesets --jq '.[] | {name,target,enforcement}'
{"enforcement":"disabled","name":"Code Quality Copilot review for default branch","target":"branch"}
{"enforcement":"active","name":"Require core CI checks on main","target":"branch"}

$ gh api repos/keyorixhq/keyorix/rulesets/<id> --jq '.rules[].type'
required_status_checks
merge_queue
non_fast_forward
deletion

$ gh api repos/keyorixhq/keyorix/rulesets/<id> --jq '.bypass_actors'
[{"actor_id":null,"actor_type":"OrganizationAdmin","bypass_mode":"pull_request"}]

$ gh api repos/keyorixhq/keyorix/branches/main/protection
{"message":"Branch not protected", ...}  # 404 — this repo uses Rulesets, not classic branch protection
```

- **Required status checks (in place)**
  `[verified by Andrei on <date> (GitHub settings): PENDING]`**.** The active ruleset names 18
  required status-check contexts: `build-and-test`, `static-analysis`,
  `lint`, `licenses`, `fuzz-targets`, `fuzz-reach`, `adr-numbers`,
  `exclusion-freshness`, `assert-leg-completeness`, `base-branch-check`,
  `gitleaks`, `helm-chart`, `helm-chart-security`, `operator`,
  `pnpm-workspace-root-guard`, `workflow-lint`, `dco-check`,
  `security-fix-regression-check`. These are CI job names from `ci.yml` and
  sibling workflows; [`testing.md`](testing.md) groups the underlying tools
  (`govulncheck`, `gosec`, `golangci-lint`, `go test -race`, `go vet`,
  `gitleaks`, `CodeQL`, `checkov`, `go-licenses`, fuzz-target staleness,
  DCO) conceptually — the two lists describe the same gate at different
  levels, not two different gates.
- **Merge queue (in place)**
  `[verified by Andrei on <date> (GitHub settings): PENDING]`**.** `grouping_strategy: ALLGREEN`,
  `merge_method: SQUASH`, `max_entries_to_build: 4`,
  `max_entries_to_merge: 5`, `check_response_timeout_minutes: 180`. Every
  merge to `main` goes through the queue; nothing merges directly.
- **No force-push, no branch deletion (in place, added 2026-10-05)**
  `[verified by Andrei on <date> (GitHub settings): PENDING]`**.**
  `non_fast_forward` rejects any force-push to `main`; `deletion` blocks
  deleting it outright. Added to the ruleset the same day this document
  was first drafted, after the bypass-actor gap below was found and
  discussed — closing two adjacent gaps in the same pass rather than
  stopping at the one originally found.
- **Bypass actor — found as a real gap 2026-10-05, resolved the same
  day, not removed**
  `[verified by Andrei on <date> (GitHub settings): PENDING]`**.** The ruleset's `bypass_actors` originally carried
  `{"actor_type":"OrganizationAdmin","bypass_mode":"always"}`, contradicting
  a "no bypass, including for maintainers" claim repeated across five other
  documents (`SECURITY.md`, `CONTRIBUTING.md`, `docs/security/testing.md`,
  `docs/security/threat-model.md`, `docs/compliance/SECURITY-VERIFICATION.md`
  — all corrected in the companion PR that found this). **Decision (Andrei,
  2026-10-05 10:39): keep the bypass as a deliberate break-glass path, but
  narrow it.** `bypass_mode` is now `pull_request` (was `always`) — the
  bypass applies only inside a pull request's own checks, for the specific
  case of a CI outage blocking an otherwise-legitimate merge, not as a
  standing way around the ruleset entirely. It remains scoped to
  `OrganizationAdmin` only (a single actor type, not named individuals),
  and every use of it is visible on the PR itself — there is no path to
  exercise this bypass that doesn't leave a visible trail on the merge. This
  document does not change the ruleset itself; the change above was applied
  by the coordinator, not generated by this docs-only pass.
- **Required reviewer — planned, not in place**
  `[verified by Andrei on <date> (GitHub settings): PENDING]`**.** `.github/CODEOWNERS`
  designates `@aibeshkov` as the intended reviewer for cryptography, auth/
  RBAC, middleware, storage migrations, the CI/CD pipeline, and this policy
  itself. Reading the ruleset directly shows **no required-reviewer rule
  exists** — the two rules are `required_status_checks` and `merge_queue`
  only, and classic branch protection reports "Branch not protected" (404).
  CODEOWNERS today documents intended ownership; GitHub does not block a
  merge on it. See "Review flow" below for why this has not mattered in
  practice so far, and why it's still listed as a gap rather than closed.

## DCO (Developer Certificate of Origin)

**In place.** `dco-check` is one of the 18 required status-check contexts
above `[verified by Andrei on <date> (GitHub settings): PENDING]`; the workflow is [`.github/workflows/dco.yml`](../../.github/workflows/dco.yml).
Every commit must carry a `Signed-off-by` trailer matching its author
(`git commit -s`); `CONTRIBUTING.md` documents this for external
contributors.

## Review flow

**Stated honestly, per this policy's own positioning:** Keyorix is written
by one person, Andrei Beshkov, using Claude Code AI coding sessions under
his direct, same-day supervision — he reviews and signs off on what merges;
there is no separate human reviewer today. This is verifiable, not asserted:
of the last 1000 commits on `main`, 939 are authored by Andrei Beshkov and
61 by `dependabot[bot]` (`git log --format='%an' -1000 | sort | uniq -c`) —
every human-authored commit in that window is his; there is no second
human account in the history to review against. `CODEOWNERS` names him as the designated reviewer for every
security-sensitive path listed above.

**A human second reviewer for crypto/auth/audit changes is a stated goal,
not a current practice.** Today's actual second-opinion mechanism is
process, not personnel: a documented adversarial-review campaign
(`keyorix-private/adversarial-review/`, referenced throughout this
codebase's ADRs and ADR-conformance ledger), AI-assisted review sessions
distinct from the implementing session, and the machine-checked ledgers
(`docs/review-coverage.tsv`, `docs/security-closures.d/`,
`docs/adr-conformance-enforced.tsv`, all three CI-enforced — see
[`testing.md`](testing.md) §4) that make "was this reviewed" and "is this
fix real" checkable rather than a matter of recollection. None of that is a
substitute for an independent second human reviewer with standing to block
a merge; this document does not claim it is.

## CI gates

**In place.** Full list, what each gate catches, and the hardening log
behind each one (what it has actually caught, not just what it's designed
to catch): [`testing.md`](testing.md) §1. Not repeated here to avoid two
documents drifting out of sync on the same list.

## Fuzzing programme

**In place.** Per-PR/weekly bounded fuzzing plus a continuous-discovery rig
on dedicated infrastructure; harness quality gates (reach/coverage-delta,
rediscovery); 93 declared `FuzzXxx` targets as of `testing.md`'s writing,
bidirectionally checked against `scripts/fuzzing/targets.d/` by CI. Full
detail: [`testing.md`](testing.md) §2.

**Embargo handling (in place).** Per `testing.md`'s own positioning note:
findings against embargoed third-party libraries (at this writing,
`crewjam/saml`, embargoed until upstream disclosure) are not detailed in any
public document — only the *mechanism* that would catch or has caught such
issues is described, never the specific finding, until the upstream advisory
ships. The `digitorus/pkcs7` embargo is lifted: GHSA-3xqc-rpq8-wgp9 has been
public since 2026-09-14 and the pinned version contains the fix (regression
guard `FuzzDigitorusPKCS7BoundedWork`).

## Dependency policy

**In place.**

- **Dependabot** (`.github/dependabot.yml`): every entry has a 7-day
  cooldown. Five ecosystems are covered. `github-actions` (`/`), `gomod`
  (one entry over `/`, `/operator`, `/migrate`, `/cli` and `/fuzzkit`,
  indirect dependencies included) and `npm` (`/web` and `/`) run monthly.
  `docker` (the Dockerfiles under `/web`, `/server`, `/operator`,
  `/cmd/keyorix-mcp`, `/cmd/keyorix-k8s-sync` and `/scripts/dast`) and
  `docker-compose` (`/` and `/scripts/dast`) run weekly; each yields one
  grouped PR (`docker-base-images`, `compose-images`) that refreshes tags
  and `@sha256` digests. The `golang` image tag is ignored for every
  semver type because it must equal go.mod's `toolchain` line, and the
  `ghcr.io/keyorixhq/*` release pins are bumped by the release process,
  not by Dependabot.
  For `gomod` and `npm`, patch and minor updates are separate groups
  (`go-patch`, `go-minor`, `npm-patch`, `npm-minor`), each yielding one PR
  across all of the ecosystem's directories, to avoid paying the fixed CI
  cost once per bump. Major updates are not grouped: each is an individual
  PR, since it can be breaking. Security updates also stay individual PRs
  and are not delayed by the monthly schedule or the cooldown. GitHub
  Actions are pinned to full commit SHAs specifically so Dependabot's
  SHA-bump support (not tag tracking) is what keeps them current; the only
  group there is `codeql-action`, which bumps its sub-actions together —
  see the file's own header comment for why an ungrouped `codeql-action`
  bump broke CI twice (#1257, #1260) before the grouping was added.
  Known trade-off: one failing update holds its whole group; the remedy is
  `@dependabot ignore` on that dependency, which lets the rest of the group
  proceed. Editing `dependabot.yml` makes Dependabot recreate every update
  at once (bursts of 19 and 10 PRs on 21 and 23 Nov 2026), so the file is
  not edited casually: change it rarely and in one commit.
- **`govulncheck`** runs on every PR/push touching Go code (`static-analysis`
  job) *and* on a standalone schedule every 3 hours
  (`.github/workflows/govulncheck-scheduled.yml`; OSV-Scanner keeps its own
  weekly cadence) — closing the gap where a new entry lands in
  `vuln.go.dev` for a symbol this code already calls, between two PRs that
  happen not to touch Go.
- **OSV-Scanner** (`.github/workflows/osv-scanner.yml`) — PR/push plus the
  same weekly schedule, a second, independently-sourced vulnerability
  database from `govulncheck`'s.
- **Trivy** (`.github/workflows/trivy.yml`) and **OSSF Scorecard**
  (`.github/workflows/scorecard.yml`) — container/dependency scanning and
  supply-chain posture scoring respectively.
- **`go-licenses`** (one of the 18 required contexts, as `licenses`) rejects
  any dependency outside an explicit permissive allowlist (MIT/Apache-2.0/
  BSD-2/3-Clause/ISC/MPL-2.0) — the allowlist was derived from the real
  dependency tree and verified to fail on an injected AGPL test dependency
  (see `testing.md` §1).

## Release signing, SBOM, and SLSA provenance

**In place.** Verification commands and the full design are published in
[`../../SECURITY.md`](../../SECURITY.md) § Verifying a Release; summarized
here with the workflow evidence:

- **Keyless signing**: `checksums.txt` and every container image are signed
  with Sigstore/cosign via GitHub's OIDC token (`sigstore/cosign-installer`
  in both `release.yml` and `docker-publish.yml`) — no long-lived signing
  key exists to leak.
- **SLSA build provenance**: `actions/attest-build-provenance` runs in both
  `release.yml` and `docker-publish.yml` (ADR-109 step 6), a second,
  independent mechanism from the cosign signature — an in-toto statement
  GitHub itself attests to, naming the exact workflow run, inputs, and
  builder identity. Verifiable with `gh attestation verify`, not just
  `cosign`.
- **SBOM**: `docker-publish.yml` emits BuildKit-native `provenance:
  mode=max` / `sbom: true` attestations pushed alongside each image;
  `release.yml` generates a CycloneDX SBOM per release binary (15 total
  across CLI/server/server-airgap/keyorix-migrate × platform/arch, per
  `SECURITY.md`); `anchore-syft.yml` additionally runs an SPDX-format SBOM
  scan (`sbom.spdx.json`) as its own CI artifact.

## Remediation SLA

**In place.** [ADR-104](../adr-104-security-remediation-sla.md) is the
internal-target and CRITICAL-definition document;
[`../../SECURITY.md`](../../SECURITY.md) § Remediation Timelines is the
authoritative published commitment (the two are deliberately split by
authority — ADR-104 itself says so — and `SECURITY.md` wins if they ever
disagree). Headline: 48h acknowledge, 7d initial assessment, 90-day ceiling
across all severities (not severity-tiered — ADR-104's Context section
explains why a severity-tiered deadline was tried first and abandoned),
1-week advance notice for High/Critical before a security release ships,
GHSA-with-CVE same day as the fix.

## Merge queue and mis-based-merge detection

**In place**, with a known structural limitation that is itself documented
rather than hidden. The merge queue (above) is the admission mechanism. A
separate, scheduled workflow,
[`mis-based-merge-detector.yml`](../../.github/workflows/mis-based-merge-detector.yml),
exists because `base-branch-check` (a required status check) turned out to
be **structurally unable to block a mis-based merge**: it only runs on
`pull_request` events and only fails when a PR's base isn't `main`, but
required-check enforcement only applies on `main` itself — so a PR based on
some other branch and merged there was never actually gated by it (verified
directly: PR #1609 merged mis-based with `base-branch-check` red). The
detector workflow is hourly, scans merged PRs in a lookback window, and
fails + files an issue for any whose base wasn't `main` — detection within
the hour instead of the days it took to notice #1563–#1566 and #1594
manually. It is deliberately *not* added to the required-checks list, for
the reason given in its own file header: doing so would recreate the exact
false reassurance `base-branch-check` already gave for weeks.
