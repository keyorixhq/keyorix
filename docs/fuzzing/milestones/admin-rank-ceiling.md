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
