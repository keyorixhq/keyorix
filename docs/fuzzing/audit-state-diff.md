# Audit-vs-state differential (KAUDITDIFF-1)

Status: harness in `server/faultops/auditdiff_*_test.go` (test code only).

Existing harnesses check parts of the audit trail: `FuzzAuditCompleteness`
("a successful catalog call writes at least one row, row `Success` agrees with the
result, chain verifies"), `FuzzDeniedOpAuditNeverSuccess` ("a denied no-effect call
writes no `Success=true` row") and the owed-audit fault oracles. None compares **what a
request changed in the store** with **what the trail says happened**. This differential
does: for each request it takes a keyed row-level snapshot of the in-scope tables before and
after, and sets the row diff beside the audit rows written during that request.

## The rule

Let `D` be the row diff (changed, added, removed rows) of the in-scope tables across one
request, and `A` the audit rows written during it.

1. **Success explains itself.** A mutating request that succeeded and changed in-scope state
   (`D` non-empty) writes at least one audit row that names an **action** (non-empty
   `event_type`) and an **actor** (`user_id`, `machine_identity_id`, or `actor_type`
   `system`). A **target** is named by `project_id`, `secret_node_id` or a non-empty
   `description`. Violation: `UNEXPLAINED-CHANGE`.
2. **Failure and denial leave no unexplained change.** A request that failed or was denied
   and still changed in-scope state (`D` non-empty) needs the same record; a refused request
   that changes nothing needs none. Violation: `UNEXPLAINED-CHANGE`.
3. **No record without the request having done something.** A mutating request with
   `D` empty must not write an audit row that claims success (`Success` not false), unless
   the event type is a read-like event (`.read`, `.view`, `.export`, `.download`, login and
   verification events), which is audited for disclosure, not for change. Violation:
   `PHANTOM-AUDIT`.
   Not applied to a request whose operation already ran earlier in the same sequence:
   the earlier run stored the value, so an unchanged state on the repeat says nothing
   about the row (enrolling MFA twice leaves the presence-only TOTP column unchanged).
4. **Denials.** Keyorix does not audit every authorization refusal (baseline recorded by
   `TestDeniedOpAuditCensus`). A denied mutating request must write a `Success=false`
   row **only** for the operations in the `adDenyRecordRequired` registry; an operation is
   added there only when its documentation or code states that its refusal is recorded.
   Any other denied request may write none. Violation: `MISSING-DENY`.
5. **Chain.** After every request `VerifyAuditChain` is valid. Violation: `CHAIN-BROKEN`.
6. Audit rows with no request are not separately checkable in a request-scoped diff;
   rule 3 is the request-scoped half of "no record without the request".

Documented-by-design silence: `knownUnauditedOperations` (see
`audit_completeness_fuzz_test.go`) is honoured; the survey's own expected hits live in
`adKnownHits` (`auditdiff_known_test.go`), each with a reason. A known hit comes from the
catalog survey (one step, fresh world, admin) and is scoped to it: it suppresses its class
on catalog steps only, never on mixed-principal steps, and a `PHANTOM-AUDIT` row covers
only the event types the survey saw (for example bulk-rotate's unconditional
`secret.bulk_rotate_attempted` summary, not a `secret.rotated` row that changed nothing).
`TestAuditDiffKnownHitsStillHit` fails on a row or event type that no longer hits.

## Tables

In scope: every model of `worldModels()` (the faultops schema, `models.AllTestModels()` plus
the extras) except those below. Rows are compared as the existing canonical form
(`canonicalRow`): timestamps by type, hash-chain hashes, and AEAD/salted material are masked,
so a change confined to masked columns is **not** seen.

| Exempt model | Reason |
|---|---|
| `AuditEvent`, `AuditCheckpoint`, `PendingAuditEvent` | the trail itself and its machinery (compared on the other side of the diff) |
| `Session` | created and touched by authentication; `last_used` flushes are timer-driven |
| `LoginAttempt` | counter, written by every authentication attempt |
| `APICallLog` | request log, not state |
| `SchedulerLockLease`, `SystemMetadata` | internal bookkeeping (lease heartbeat, checkpoint key material) |
| `StatsSnapshot`, `DeploymentStatsSnapshot`, `CompliancePostureSnapshot`, `HygieneTrendSnapshot` | derived, recomputed by background work |
| `MFAChallenge`, `MFAStepupToken`, `MFAStepUpGrant`, `WebAuthnSession`, `SSOLoginState`, `PasswordReset` | short-lived authentication flow state; the completed flow is audited by its outcome |
| `Notification` | derived delivery state of an event, not an authority change |

The list is code (`adExemptModels`) and a test proves every entry names a real model.

## What this does not verify

- That the audit row's **content** is right (target id matches the changed row, diff text);
  only presence, action, actor and a target field are checked.
- Writes by background jobs, other transports (gRPC, SCIM, CLI) beyond what `opCatalog`
  and the mixed-principal ops already drive, and requests the generators do not produce.
- Changes in masked columns, or in exempt tables.
- Hidden effects outside the database (email, outbound calls, files).
- Request-to-row attribution under concurrency: requests run one at a time.
