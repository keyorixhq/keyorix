# An effects model for the fault-injection and authorization oracles

Design note (FIX-EFFECTS-MODEL-1). Not an ADR. Nothing in product code changes;
the prototype is test code only and is not wired into `checkOraclesReporting` or
`FuzzAuthzSeq`.

## Problem

Two oracle families assume a model of what an operation does that the product does
not follow:

- `server/faultops` (`FuzzStorageFaultOperations`, `FuzzIOFaultOperations`): oracle (a)
  says a reported error leaves the state equal to the pre-fault state and a reported
  success equals the fault-free reference; (d) says an effect-then-error leaves the
  old or the new state, never a mix; R2 says a success has an audit event.
- `server/authzdiff` (`FuzzAuthzSeq`): the single-actor model decides what a step
  answers on every transport.

Eight findings were the model, not the product: KFZ-2026-183, 197, 198, 208, 230,
231, 092, and 209 (by design). Each was repaired by a new, differently shaped
exemption. Today there are about nine such shapes in `faultops` alone
(`bestEffortTables`, `opScopedBestEffortTables`, `effectThenErrorExclusion`,
`consumeFirstExemption`, `oracleAByDesignError`, `ssoClassCAccountsForDiff`,
`bulkPartialFailureAccountsForDiff`, `multiStepFirstCallAmbiguousCommit`,
`knownOpenTolerance`) and three inline predicates in `runSeq` (`legacyRoleAtProject`,
`revokeOfAbsentGrant`, `alreadyHeld`). Every new false positive adds a tenth.

The aim is one declaration that says what an operation may leave behind, so a false
positive is fixed by a declaration and a real partial commit still fails.

## The eight cases

| KFZ | What the oracle assumed | What the system does | Fact the oracle needed |
|---|---|---|---|
| 183 | R2: a successful op under a sticky ENOSPC has an audit event, judged on the attributed statement only | Reads still work on a full disk, so the session-liveness read falls back and answers correctly; the post-success `secret_template.applied` audit append is best-effort, lost to the same sticky disk and swallowed by design | Under a sticky fault the audit append is an effect that may be absent; state oracles keep applying to every business table. Today the fix (`!stickyDisk`) switches state checks off wholesale |
| 197 | (a)/(d): a denied step-up leaves the state unchanged | The grant write lands, the step-up is denied, the undo consumes the grant; the matched TOTP step stays burned (replay protection) and the login slot is kept | A per-op declaration: `MFASecret.LastUsedStep` may change, `LoginAttempt` +1, `MFAStepUpGrant` +0..1, and afterwards no live grant (a compensating action) |
| 198 | The model allows a role grant for an admin | A legacy role (editor) at a project is refused 400 on every transport (LEGACY-ROLES-GLOBAL-1) | An argument-precondition refusal that does not depend on the actor, with the answer every transport must give |
| 208 | The model allows a global admin to revoke a grant | The second revoke of a grant already gone is not-found on every transport; state unchanged | A state-precondition refusal ("the row the revoke wants gone is already gone"), read from the state before the step, with the answer and "state unchanged" |
| 230 | (a): an invitation accept that errors changes nothing | Every fault in the pre-account calls (reads, the uniqueness pre-checks, the create transaction) refuses the accept before any write; what is left is the login slot and a failure audit, exactly what a dead link costs | The set of calls before the first write, with the declared leftover (`LoginAttempt` +1, outcome logs). It is derivable from the fault-free call trace, today a hand-kept tuple list |
| 231 | (a): a lost COMMIT retried under the same key stores the same row | On Postgres the rolled-back INSERT burns a serial, so the retry stores the same row under id 2 | An idempotent repeat: the effect equals the reference up to surrogate keys. Fixed by making `LoginAttempt.ID` presence-only in the snapshot |
| 092 | The model allows `machine.token.issue` for a roles.assign-only user | After #4332 core, REST and gRPC all deny; state unchanged | Not an effect: model drift. The signal is "all transports agree, state unchanged, the model disagrees", which should be a distinct finding class that points at the model entry |
| 209 | (a): an invitation that reports an error changed the state | By design since #4963: the credential commits, the display record is written afterwards, and when that write fails the credential is withheld and the error returned; a resend supersedes it | By-design: a waiver with a reference and a proving test, not an oracle fix |

## Options

All three options give the oracle the fact it was missing; they differ in where the
fact lives and what checks it.

### (a) A declared table per operation

One typed entry per tuple or per step kind: tables that may change and by how much
(pure addition of at most n rows, named columns changing in place), a
post-condition for a compensating action (no live grant), idempotent repeats
(compare up to surrogate keys), and for the authz driver the precondition and the
answer every transport must give. Everything the entry does not name must be equal.

- **Needs from the product:** nothing. The facts are already in the code and its
  tests; the entry cites them (`ref`, `provingTest`).
- **A real partial commit still fails:** the checker rejects any difference the
  entry does not declare. Example 1: a denied step-up that leaves a live grant fails
  the post-condition (`post-condition-failed(MFAStepUpGrant)`). Example 2: a
  not-found revoke that also writes a grant row fails (`O-E:declared-refusal-changed-state`);
  so does a row landing in a table the op does not declare. Both run in the
  prototype.
- **Maintenance cost:** one entry per tuple or step kind; it replaces the bespoke
  table rather than adding to it. The entries for pre-write refusals (230) can be
  derived from the fault-free trace; until then they are hand-kept.
- **Stale entry:** each entry must be driven by a real run and fail if no declared
  table changed (the prototype does this for 197); the existing
  `*_AreLoadBearing` tests are the pattern. For the authz table an entry whose
  precondition matches no step in the seed corpus is stale. For 092 the model
  disagreeing with all transports with state unchanged is reported as `model-drift`
  naming the model entry.
- **Waiver (209):** an entry with a `waiver` ref (KFZ id, design comment, proving
  test). It is counted and listed as waived, never as passed, and is subject to the
  same load-bearing check.

### (b) Allowed final-state sets computed from the audit log

Derive the allowed states from the audit events the run wrote.

- **Needs from the product:** an audit event for every effect, written atomically
  with it.
- **A real partial commit still fails:** only where an event exists. A partial
  commit that also lost its audit row looks like nothing happened. Oracle (d)
  already says `AuditEvent` records the reported outcome rather than the storage
  effect, and the audit writes are best-effort in exactly the cases that matter
  (183, 209).
- **Maintenance cost:** low per case, but it needs product changes first.
- **Stale entry:** nothing to go stale; but a missing or wrong audit event
  silently widens the allowed set.
- **Waiver (209):** not expressible; 209 is the case where the audit row is the
  thing that failed.

The system under test would be the source of truth for its own oracle. Not
recommended as the primary mechanism.

### (c) A snapshot set: pre, post and declared intermediate states

Allow the final state to be any of pre, post-fault-free, or a declared intermediate
snapshot (the encryption harness already does this per seam and kind as OLD, NEW or
EITHER).

- **Needs from the product:** nothing, but each intermediate state is a whole
  snapshot.
- **A real partial commit still fails:** only if it differs from every listed
  snapshot. Snapshots contain keys, timestamps and ids, so it needs the same
  presence-only handling as 231 and it breaks on any unrelated column change.
- **Maintenance cost:** highest; one full state per tuple, regenerated with every
  schema change.
- **Stale entry:** a snapshot goes stale on any schema change, which is noise, not
  signal.
- **Waiver (209):** as an extra allowed snapshot, with no description of what was
  allowed.

## Recommendation

Option (a), with (c)'s pre/post comparison kept as the default for everything that
has no entry, and audit rows kept as a cross-check only (never an allowance).

Reasons: it is the only option where an entry says what may change and everything
else fails; it needs nothing from the product; and it already exists in nine
fragments, so this unifies rather than adds. Suggested shape:

- one type (`effectDecl`) and one checker, with the registry pattern
  (`REGISTRY-ENTRIES.md`), one file per entry;
- existing tables are migrated when touched, not in one change;
- the authz driver gets the same table for step-level preconditions, replacing the
  inline predicates, with the `invalidArg` fact declared once (today
  `ops_test.go` and `runSeq` each hold it).

## Prototype

Test code only: `server/faultops/effect_model_prototype_test.go` and
`server/authzdiff/seq_effects_prototype_test.go`. Neither is called from the fuzz
drivers.

- **Fault injection, KFZ-2026-197.** `effectDecl` + `declaredEffectViolations`, run
  on the real tuple (`REST POST /api/v1/auth/mfa/stepup`, `CreateMFAStepUpGrant#1`,
  effect-then-error) through `driveFaultCase`. Green: the real run is accepted.
  Red: the bare error-branch comparison flags it; dropping `LoginAttempt` from the
  entry fails the test. Planted real partial commits all fail: a live grant, two
  grant rows, a row in an undeclared table, a lost row, a change beyond the
  declared column.
- **Authz model, KFZ-2026-208.** `stepEffectDecls` + `runDeclaredSteps` on the real
  three-transport world. Green: the second revoke passes. Red: without the
  declaration the same sequence is `O-S:step-vs-model`. Planted failures: a
  transport that succeeds on a revoke of an absent grant, a not-found answer that
  also writes a grant, a held grant's revoke answered not-found (not absorbed), a
  transport that accepts a legacy role at a project.

Limits, stated plainly:

- 198 is not red without its declaration in `runDeclaredSteps`: the bare step logic
  treats an all-400 consensus as no verdict, so 198's false positive was in another
  path. The prototype's gain for 198 is that the planted accept is caught, which the
  inline `continue` in `runSeq` cannot see (it logs 0 findings on the same plant).
- In the 197 run the denied step-up leaves no grant row at all; the declared
  `MFAStepUpGrant +0..1` allows both, and the post-condition is what carries the
  weight.
- `alreadyHeld` (repeated grant) is not in the prototype; it is one more row.
- Only role grant and revoke are modelled in the authz driver.

## Out of scope

Rewriting the oracles, product code, resource budgets, library quirks
(FIX-ORACLE-QUIRKS-1).
