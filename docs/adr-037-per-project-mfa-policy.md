# ADR-037: Per-project MFA policy

**Status:** Accepted
**Date:** 2026-06-12

## Context

ADR-034 added a deployment-wide MFA mandate (`security.require_mfa`): when on, any
interactive session without a second factor is confined to the enrolment endpoints
until the user enrols. That is all-or-nothing — it cannot express "the
**production** project requires MFA, but the sandbox doesn't." Teams running a
single Keyorix install across projects of differing sensitivity need step-up
assurance scoped to the sensitive projects, without forcing MFA on everyone.

## Decision

Add a **per-project MFA requirement** (`Project.RequireMFA`). When set, an
interactive session **without a second factor** is denied access to that project's
scoped resources, even when the deployment-wide policy is off.

- **Model:** `Project.RequireMFA bool` (additive column, default false). Toggled
  via `PUT /api/v1/projects/{id}` with `{"require_mfa": true|false}`. **Corrected
  2026-12-28**: changing `require_mfa` needs `roles.assign` at the project, not
  only the `secrets.write` that other project edits need, so a plain writer
  cannot switch the project's MFA enforcement off; this is stricter than the text
  said, and `TestProjectService_UpdateRequireMFANeedsRolesAssign`
  (`server/grpc/services/project_service_test.go`) pins it. A nil field leaves
  it unchanged. The toggle is audited
  (`project.mfa_requirement_enabled|disabled`).
- **Enforcement** lives at the HTTP authorization layer, where the request's
  interactivity is known. `ProjectMFABlocked` denies (403 `ProjectMFARequired`)
  iff the caller is an **interactive session** (`SessionAuth`) **without** a second
  factor **and** the resolved scope's project requires MFA. It is applied:
  - in `RequireScopedPermission` (covers all secret read/write/version/list and
    other project-scoped middleware routes). **Corrected 2026-09-07**: this
    previously described dynamic-secrets issue/list/revoke (ADR-035) and
    rotation-policy create as authorizing in-handler, as a second bullet
    alongside the middleware. Post-#1645, those dynamic-secrets routes moved
    onto `RequireScopedPermission` too (`server/http/router.go`) — only
    rotation-policy `Create` still applies the gate in-handler
    (`rotation_policies_handler.go`). The security outcome is unchanged
    either way (the gate still fires on every project-scoped path); this is
    a routing-detail correction, not a coverage gap.
- **Exemptions mirror the deployment-wide policy:** non-interactive credentials
  (PAT / machine token / OIDC) are **exempt** — they cannot carry a second factor
  and blocking them would break automation. ~~A session whose user already has TOTP
  or a passkey passes (their session is inherently second-factor-backed).~~
  *Replaced by the F-037-1 bullet below and Amendment 2026-12-24: the session's
  second-factor stamp decides, not the account's enrolment.* The
  project lookup is skipped entirely unless the caller is interactive-without-MFA,
  so MFA-backed and automated callers pay no cost.
- **Amended (F-037-1): the session's own second factor decides, not the account's
  enrolment.** An account that has TOTP or a passkey enrolled but signed in with a
  password alone (or whose session predates the flag) is still "without a second
  factor" for this gate. The login that verified a second factor stamps
  `sessions.second_factor` (schema epoch 13) and only that stamp passes
  (`UserContext.SessionSecondFactor` over HTTP, the same field on the gRPC auth
  context in `enforceProjectMFA`). Sessions older than the upgrade carry no stamp, so on
  an MFA-required project they fail closed: the user signs in again with a second
  factor (`docs/upgrading.d/session-ceiling-and-mfa-session-factor.md`).
  Guards: `TestProjectMFABlocked_EnrolledAccountWithoutSessionSecondFactor`,
  `TestEnforceProjectMFA_EnrolledAccountWithoutSessionSecondFactor`,
  `TestSessionSecondFactor_StampedOnlyBySecondFactorLogin`.

## Why the HTTP layer, not core `Authorize`

`AuthorizePrincipal` cannot distinguish an interactive session from a PAT — both
resolve to actor type "user" — and it has no `SessionAuth` signal. The
interactivity marker lives only on the request's `UserContext`. So the policy is
enforced where that context exists (the authorization middleware and in-handler
authorizers), consistent with where `EnforceMFAEnrollment` already runs.

## Relationship to the deployment-wide policy

The two compose: `security.require_mfa` is a floor applied to every endpoint via
`EnforceMFAEnrollment`; the per-project flag is an additional gate on a specific
project's resources. When the global policy is on, an un-enrolled user never
reaches a scoped route anyway; when it is off, the per-project flag still protects
the projects that opt in. A passkey (ADR-036) satisfies either requirement. *(Amendment 2026-12-24: for the deployment-wide floor an enrolled passkey satisfies it; for the per-project gate only a session stamped by a passkey or TOTP login does.)*

## Verification

Core tests: `UpdateProject` toggles `RequireMFA` (and a nil leaves it unchanged),
`ProjectRequiresMFA` reflects it, the toggle audits exactly once (no re-audit on a
no-op), and a missing project errors. Middleware tests over a real store:
interactive-without-MFA is blocked on an MFA-required project but not on an open
one; an MFA-backed session passes; PAT and machine identities are exempt; global
scope (projectID 0) is never subject to a project policy. `make build` + full
suite + `go vet` green.

## Deferred

Per-environment MFA granularity; requiring a *fresh* re-authentication / step-up
within an active session (today "the session carries a second factor" suffices, see the F-037-1
amendment above); a project-level minimum factor
strength (e.g. require a phishing-resistant passkey, not just TOTP); surfacing the
flag in the CLI/gRPC project commands.

## Amendment 2026-12-24 (ADR-AMEND-1): the session stamp decides

The per-project gate admits an interactive session only when the session itself
carries the second-factor stamp (`Session.SecondFactor`), set by the login that
verified TOTP, a recovery code or a passkey. Whether the account has TOTP or a
passkey enrolled does not matter to this gate. The first Exemptions sentence,
which said an enrolled account's session passes, contradicted the F-037-1 bullet
under it; it is struck above and the F-037-1 bullet is the rule.

The deployment-wide `security.require_mfa` floor is different: it checks
enrolment, and an enrolled passkey satisfies it.

The stamp's lifecycle (set at login, kept by a refresh, absent on impersonation
sessions, what ends sessions when factors change) is in
[ADR-135](adr-135-session-and-impersonation-lifecycle.md), section A3. Tests:
`TestSessionSecondFactor_StampedOnlyBySecondFactorLogin`
(`internal/core/session_second_factor_f037_test.go`),
`TestProjectMFABlocked_EnrolledAccountWithoutSessionSecondFactor`
(`server/middleware/project_mfa_session_factor_test.go`).
