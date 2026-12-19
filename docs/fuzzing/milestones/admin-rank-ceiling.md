# Milestone predicates: admin-rank ceiling chain

Status: written, compiled, not yet measured. The replay and the A/B measurement
below are pre-registered here **before any run**; nothing in this document is a
measured result.

Harness: `FuzzMixedPrincipalAuthorityMilestones` in
`server/faultops/mixed_principal_authority_milestones_fuzz_test.go`, built only
with `-tags milestones`. Mechanism: `fuzzutil.Milestone` /
`fuzzutil.MilestoneSet` (`internal/fuzzutil/milestone.go`). Reach report:
`TestMilestoneReach` (same file) on top of `internal/fuzzutil/milestonereach`.

## Why this target

The brief named the `/system` proxy target-authority chain. That tier was
deleted (PR #2171, ADR-108 Phase 6 step 14c-1; see the header of
`mixed_principal_authority_fuzz_test.go`). The same chain, from authenticated
principal through admin gate, target resolution and rank computation to the
ceiling comparison, survives as
`requireAdminRankCeilingForTarget` → `requireEqualOrGreaterAdminAuthority`
(`internal/core/authz.go`) on the live user-admin routes
(`PUT /api/v1/users/{id}`, `POST /api/v1/users/{id}/revoke-sessions` and eight
other callers). This is the chain targeted here.

Why it is the right first target for milestones:

- **Depth.** Reaching the interesting comparison needs five things in
  sequence: an actor that clears the global `users.write` gate, a target that
  is a different user, a target with grants at one or more scopes, the
  per-scope permission sets computed, and the actor's holdings compared scope
  by scope. Every step depends on grant state that earlier requests created.
- **What the existing harness reaches.** `FuzzMixedPrincipalAuthority` (M1)
  decodes 3 bytes into one of 144 (principal, op, project) triples and seeds
  all 144. Its only ceiling-gated ops (suspend, delete) target the bootstrap
  admin, whose role bypasses permission checks. So M1 only ever reaches the
  bypass branch (`authz.go:850`). It never reaches the per-permission,
  per-scope comparison (`authz.go:866-882`), and every state it can reach is
  already in its seeds. That is the shallow-harness shape where A1
  (StateEdge) measured no benefit.
- **What random sampling reaches here.** Model estimate from the predicate
  definitions over uniformly random bytes (computed, not a fuzz run):
  - M1 to M3 are common at any length.
  - M6 is never reached by inputs of 5 bytes or fewer (it needs 4 specific
    grants, so at least 9 bytes).
  - At 9 bytes, M6 is reached by about 1 input in 500. At 17 bytes (8
    steps), about 1 in 55.

  So the deepest milestone is **not** out of reach for uniform sampling at
  full length. What the measurement tests is narrower and matches the
  revisit condition: starting from 3-5 byte seeds, do retained stepping
  stones (M3/M4 inputs) let the mutator grow inputs to the ≥ 9-byte tuple
  sooner than plain code coverage does? The per-input cost (a full
  `newFaultWorld` and about 15 HTTP setup calls) keeps the execution budget
  small, so the stepping stones matter.

## Input grammar

`decodeMilestoneInput`: byte 0 bit 0 picks the final route (0 = `PUT
/api/v1/users/{target}` renaming the display name, 1 = `POST
/api/v1/users/{target}/revoke-sessions`). Then up to 8 byte pairs follow. Each
pair is one role grant made by the bootstrap admin: first byte bit 0 picks the
subject (0 = actor, 1 = target); the second byte is `role + 4*scope`. Roles:
0 `users.write+users.read`, 1 `secrets.read+secrets.write`, 2 `secrets.read`,
3 `roles.assign+roles.read`. Scopes: 0 global, 1 project A, 2 project B. The
model reads only grants the server accepted (2xx). The actor then makes the
final call against the target.

Seeds (`milestoneSeeds`) reach M1-M3 only, on purpose.

## Milestone table

Every predicate is a pure function of the observation
(`msObservation`). The observation contains only the following, and the model
never calls core:

- the grants the harness made and saw accepted;
- the roles' permission sets, which the harness itself defined;
- the final call's HTTP status;
- the number of `user.admin_rank_ceiling_refused` audit rows the call added.

Predicates are in `milestonePredicates` / `evalMilestoneModel` and are
pinned by `TestMilestonePredicates_Table`.

| id | predicate | source ref | expected reachable | reached by a seed |
|----|-----------|------------|--------------------|-------------------|
| M1-gate (0) | actor holds `users.write` at global scope (a project-scoped grant does not count) | `server/http/router.go:963` and `:971` (`RequirePermission(users.write)`), `server/middleware/auth.go:1261` (global scope) | yes | yes |
| M2-ranked (1) | target holds at least one accepted grant, so the ceiling has a scope to check | `internal/core/authz.go:844` (`targetRoleSnapshot`), `:848` (scope loop); the self-exemption at `:1004` never applies (actor ≠ target) | yes | yes |
| M3-refused (2) | the final call added at least one `user.admin_rank_ceiling_refused` audit row | `internal/core/authz.go:1031` (`writeAuditEventFailed(… EventAdminRankCeilingRefused …)`), reached from `users.go:728` / `account_sessions.go:49` | yes | yes |
| M4-passed (3) | final call returned 2xx and M2 holds (the comparison ran over at least one target permission and passed) | `internal/core/authz.go:875` (`c.Authorize` per target permission and scope), then `users.go:732` / `account_sessions.go` proceed | yes | no |
| M5-widened (4) | M4, and some target permission at a project scope is covered only by an actor grant at a broader (global) scope, not an exact-scope grant | `internal/core/authz.go:875` resolving through the global-covers-project widening | yes | no |
| M6-wrongscope (5) | M3, the target holds grants at ≥ 2 scopes, exactly one target scope is uncovered, it is a project scope, and the actor holds every missing permission there at a *different* project | `internal/core/authz.go:848-880`: the loop passes one scope and refuses at the next (`:880`) | yes | no |

M6 is the deepest. It is the input a scope comparison that ignored the project
id would wrongly accept, so a retained M6 input is exactly what the deny oracle
needs to catch that bug class.

## Oracle

The oracle is deny-direction only, as in M1. If the actor lacks global
`users.write`, or any target scope is uncovered (the contract in
`requireEqualOrGreaterAdminAuthority`'s doc), the call must change no
non-audit state. The model stays out of ADR-084 bypass roles by construction:
the harness grants none. Pinned by `TestMilestoneModel_DenyDirection`.

## Default build is unchanged

The harness file carries `//go:build milestones`. Without the tag:

- the package's test list is the same as on main (no `Milestone*` test or
  fuzz target is compiled);
- `mixed_principal_authority_fuzz_test.go` is untouched;
- `fuzzutil.Milestone` is new code that no default-build caller reaches.

## Replay: milestone-reach report (pve01, not run on the Mac)

`TestMilestoneReach` replays every file in `-milestone-corpus` with edges off.
It prints a per-input table (an X per milestone reached) and the first-reach
time per milestone (from file mtime: Go writes a retained input once, when it
finds it). With `-milestone-report` it also writes a TSV. It then checks
`milestoneCriteria` and fails the test if a criterion is not met. Without the
flag it skips.

## Pre-registration (written before any run)

**Question.** On this harness, do milestone edges shorten the time until the
fuzzer first retains an input that reaches M6, and do they make the retained
corpus reach M5/M6?

**Arms.** One commit, one binary (`-tags milestones`), one machine (pve01),
runs strictly serial, nothing else fuzzing on the host.

- A (with milestones): `KEYORIX_MILESTONES_EMIT=1`.
- B (without milestones): `KEYORIX_MILESTONES_EMIT=0`. Same decoder, world,
  predicates and oracle; only the synthetic edges are off.

**Repeats.** 3 per arm, interleaved A1 B1 A2 B2 A3 B3. Each run uses
`-fuzztime 2h -parallel 4` and starts from the seed corpus only. The fuzz
cache directory is emptied before every run and copied out (mtimes preserved)
after it.

**Metrics (per run, all from the replay of that run's retained corpus).**

1. **TTFR-M6 (primary).** Earliest mtime among retained inputs reaching M6,
   minus the run's start time `T0`. If no input reaches M6, the run is
   censored at 7200 s.
2. **Reach (secondary).** Whether ≥ 1 retained input reaches M5, and whether
   ≥ 1 reaches M6 (`milestoneCriteria`: `M5 >= 1`, `M6 >= 1`). Also the
   counts of retained inputs reaching M3-M6, reported but not used to decide:
   arm A retains more inputs by construction, so counts are biased toward A.
3. TTFR for M4 and M5, reported only.

**Validity preconditions.** If any of these fail, the run is void and is
re-run after a fix, not interpreted.

- Arm A's retained corpus contains ≥ 1 input reaching M3 or M4, and the `go
  test` log shows new interesting inputs beyond the baseline. If A retains
  nothing at milestone level, the edges are not wired in the instrumented
  build.
- The replay reports 0 decode errors, and setup errors on ≤ 5 % of inputs.
- No other fuzz or benchmark load on pve01 during the run.

**Decision rule.**

- **Benefit** if TTFR-M6 for A is below B in ≥ 2 of 3 pairs, **and** the
  median TTFR-M6 ratio A/B is ≤ 0.5. Action: extend milestones to a second
  sequence-dependent target.
- **No benefit** if either condition fails. Action: record it as the second
  negative after A1 and close G3 for this harness class.
- Arm A alone meeting `milestoneCriteria` in 3/3 runs is reported but does not
  by itself count as benefit.

**Findings.** An `EFFECT-WITHOUT-AUTHORITY` failure in either arm is a real
authorization finding. The run stops; the reproducer goes to the coordinator
under the security rules and never into a public artefact.

### Exact commands (pve01; `$REPO` = a keyorix checkout at the PR head)

```sh
cd "$REPO"
export GOCACHE=/root/ms1/gocache GOFLAGS=
FZ=$GOCACHE/fuzz/github.com/keyorixhq/keyorix/server/faultops/FuzzMixedPrincipalAuthorityMilestones
mkdir -p /root/ms1/runs
# warm the build cache once, then drop whatever it retained
go test -tags milestones -run '^$' -fuzz '^FuzzMixedPrincipalAuthorityMilestones$' -fuzztime 1x ./server/faultops/
rm -rf "$FZ"
# one run (repeat for A1 B1 A2 B2 A3 B3; ARM=A sets EMIT=1, ARM=B sets EMIT=0)
RUN=/root/ms1/runs/A1; EMIT=1; mkdir -p "$RUN"; rm -rf "$FZ"
date +%s > "$RUN/T0"
KEYORIX_MILESTONES_EMIT=$EMIT go test -tags milestones -run '^$' \
  -fuzz '^FuzzMixedPrincipalAuthorityMilestones$' -fuzztime 2h -parallel 4 \
  ./server/faultops/ > "$RUN/fuzz.log" 2>&1
cp -rp "$FZ" "$RUN/corpus"
# replay (edges off regardless of arm)
KEYORIX_MILESTONES_EMIT=0 go test -tags milestones -timeout 3h -count=1 \
  -run '^TestMilestoneReach$' -v ./server/faultops/ \
  -args -milestone-corpus="$RUN/corpus" -milestone-report="$RUN/reach.tsv" > "$RUN/reach.log" 2>&1
```

The `go test -fuzz` exit status of a run that hits no failure is 0. A
non-zero exit means a finding or a crash; read `fuzz.log` before going on. The
replay exits non-zero when a criterion is not met, which is expected for some
B runs. TTFR-M6 per run is
`min(mtime_unix where M6-wrongscope == 1) - T0`, both read from `reach.tsv`
and `T0`.
