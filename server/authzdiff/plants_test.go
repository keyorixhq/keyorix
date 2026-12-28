package authzdiff

import (
	"bufio"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The Phase 3 plants, kept as a permanent self-test: the harness must keep
// detecting each of them. A plant is applied with `go test -overlay`, so the
// working tree is never edited; the child run sweeps only the planted op.
//
// Each plant must:
//   - still find its anchor exactly once (else the production code moved and
//     the plant must be re-pointed — the test says so, it does not skip);
//   - produce at least minUnexplained cases in its bucket (default
//     "unexplained"), ALL on op;
//   - and the same restricted sweep WITHOUT the overlay must produce zero
//     cases in that bucket (the detection is the plant's, not pre-existing
//     noise).
//
// A plant whose bucket is a waiver (not "unexplained") does NOT prove that a
// strict sweep fails on the defect: it proves only that the harness still
// RECORDS it, in that waiver, where a clean tree records none.
//
// Opt-in (AUTHZDIFF_PLANTS=1): each plant compiles the server packages with an
// overlay and runs a restricted sweep, ~1-2 min per plant — far over the 10 s
// default budget. CI runs it as its own job (authzdiff-plants in ci.yml):
// nightly schedule, manual dispatch and ci:full-labelled PRs only, never the
// merge queue.
type plant struct {
	name         string
	file         string // repo-relative
	anchor, repl string
	// alsoAnchor/alsoRepl is an optional second edit in the same file, for a
	// defect that only shows once two defence-in-depth checks are both gone.
	alsoAnchor, alsoRepl string
	op                   string
	minUnexplained       int
	// bucket is the partition bucket the plant's cases must land in; "" means
	// "unexplained" (a strict sweep fails on them).
	bucket string
}

func (pl plant) wantBucket() string {
	if pl.bucket == "" {
		return "unexplained"
	}
	return pl.bucket
}

var plants = append([]plant{
	{
		name: "name-based-role-check",
		file: "internal/core/machine_token.go",
		anchor: "\tif err := c.requireGranterHoldsRolePermissions(ctx, actorID, roleID, scope, actorIsMachine); err != nil {\n" +
			"\t\treturn err\n\t}\n",
		repl: "\tif isAdminRoleName(role.Name) { // PLANT: pre-FIX-1 name-based check\n" +
			"\t\tif err := c.requireAdminAuthorityAt(ctx, actorID, scope.ProjectID); err != nil {\n" +
			"\t\t\treturn err\n\t\t}\n\t}\n\t_ = actorIsMachine\n",
		op:             "machine.role.assign",
		minUnexplained: 50,
	},
	{
		name: "grpc-guard-removed",
		file: "server/grpc/services/machine_identity_service.go",
		anchor: "\tif err := authorizeScoped(ctx, s.core, user, permRolesAssign, core.Scope{ProjectID: uint(req.GetProjectId())}); err != nil {\n" +
			"\t\treturn nil, err\n\t}\n\t// core.RevokeMachineToken does not evict",
		repl:           "\t// PLANT: guard removed\n\t// core.RevokeMachineToken does not evict",
		op:             "machine.token.revoke",
		minUnexplained: 50,
	},
	{
		name:           "router-gate-removed",
		file:           "server/http/router.go",
		anchor:         `r.With(customMiddleware.RequirePermission(permUsersWrite)).Delete("/{id}", groupHandler.DeleteGroup)`,
		repl:           `r.Delete("/{id}", groupHandler.DeleteGroup) // PLANT: gate removed`,
		op:             "group.delete",
		minUnexplained: 10,
	},
	{
		// Removes the gRPC write gate on group delete, keeping the read gate:
		// only principals with users.read but not users.write are exposed
		// (26 unexplained cases at introduction), hence the lower floor.
		name: "grpc-delete-gate-removed",
		file: "server/grpc/services/group_service.go",
		anchor: "\tif err := authorizeGlobalMutation(ctx, s.core, actor, permUsersRead, permUsersWrite); err != nil {\n" +
			"\t\treturn nil, err\n\t}\n\tif err := s.core.DeleteGroup(",
		repl: "\tif err := authorizeGlobal(ctx, s.core, actor, permUsersRead); err != nil { // PLANT: write gate removed\n" +
			"\t\treturn nil, err\n\t}\n\tif err := s.core.DeleteGroup(",
		op:             "group.delete",
		minUnexplained: 20,
	},
	{
		// Removes the gRPC route-group read gate on group delete, keeping the
		// write gate: gRPC then allows a principal REST refuses at the /groups
		// route group. No waiver may absorb it.
		name: "grpc-group-read-gate-removed",
		file: "server/grpc/services/group_service.go",
		anchor: "\tif err := authorizeGlobalMutation(ctx, s.core, actor, permUsersRead, permUsersWrite); err != nil {\n" +
			"\t\treturn nil, err\n\t}\n\tif err := s.core.DeleteGroup(",
		repl: "\tif err := authorizeGlobal(ctx, s.core, actor, permUsersWrite); err != nil { // PLANT: read gate removed\n" +
			"\t\treturn nil, err\n\t}\n\tif err := s.core.DeleteGroup(",
		op:             "group.delete",
		minUnexplained: 20,
	},
	{
		// V5: removes ReassignOwnedSecrets' own roles.assign@project gate — the
		// exact #G10 regression (the function once had "no independent
		// authorization of its own", and the per-secret continue-on-error below
		// masks every denial as a silent (0, nil) success). With the gate gone the
		// core leg returns no error for any principal that passes input
		// validation, so it over-allows everyone the model denies. REST keeps its
		// router gate and the op has no gRPC leg, so only the core leg diverges:
		// "core allows, every present transport denies, the model denies". Until
		// #4161 that shape was the known-04 waiver and this plant could only
		// prove the harness RECORDED it (240 known-04 cases planted, 0 clean, at
		// introduction). known-04 is now removed (its last op, bulk.suspend, got
		// its core project gate), so the same core-only over-allow is "unexplained"
		// and this plant proves a strict sweep FAILS on a dropped core gate while
		// both transports still gate the op — the defence-in-depth regression the
		// partition used to be blind to.
		name: "reassign-owner-core-gate-removed",
		file: "internal/core/secret_reassign_owner.go",
		anchor: "\tif allowed, err := c.AuthorizePrincipal(ctx, actorKind, actorID, permRolesAssign, Scope{ProjectID: projectID}); err != nil {\n" +
			"\t\treturn 0, fmt.Errorf(\"%s: %w\", i18n.T(\"ErrorRetrievalFailed\", nil), err)\n" +
			"\t} else if !allowed {\n" +
			"\t\treturn 0, permissionDeniedf(\"%s: %s\", i18n.T(\"ErrorPermissionDenied\", nil), \"not authorized to reassign secrets in this project\")\n" +
			"\t}\n",
		repl:           "\t_ = actorKind // PLANT: core roles.assign@project gate removed\n",
		op:             "secret.reassign.owner",
		minUnexplained: 10,
	},
	{
		// V5: removes ActivateBreakGlass's IsProjectMember refusal — the
		// self-elevation gate. Its earlier form (GetUserRoleIDsAt, which matches
		// project_id = 0 OR P) let the install-wide baseline count as membership
		// and any authenticated user self-grant the emergency role on ANY project
		// (#284-era). With the refusal gone, core grants the emergency role to any
		// user who passes input validation, and REST and gRPC — which have no gate
		// of their own on this op — over-allow the same non-members, so every leg
		// allows what the memberOnly model rule denies.
		//
		// Both membership checks are removed: INFOSEC-LIVENESS-RECHECK-1 (C11)
		// repeats the question inside the write transaction (grantBreakGlassTx),
		// so removing only the first check became an equivalent mutant (0
		// unexplained cases, nightly authzdiff-plants red from 2026-12-27).
		name:           "breakglass-activate-membership-gate-removed",
		file:           "internal/core/break_glass.go",
		anchor:         "\tif !affiliated {\n\t\treturn nil, refuseBreakGlass(fmt.Sprintf(\"%s: %s\", i18n.T(\"ErrorPermissionDenied\", nil), \"break-glass is available only to members of the project\"), ErrBreakGlassNotProjectMember, ErrPermissionDenied)\n\t}\n",
		repl:           "\t_ = affiliated // PLANT: break-glass membership gate removed\n",
		alsoAnchor:     "\tif !member {\n\t\treturn nil, refuseBreakGlass(fmt.Sprintf(\"%s: %s\", i18n.T(\"ErrorPermissionDenied\", nil), \"break-glass is available only to members of the project\"), ErrBreakGlassNotProjectMember, ErrPermissionDenied)\n\t}\n",
		alsoRepl:       "\t_ = member // PLANT: break-glass in-transaction membership recheck removed\n",
		op:             "breakglass.activate",
		minUnexplained: 10,
	},
	{
		// V8: removes the access-review campaign-open router gate
		// (RequireScopedPermission roles.assign@project). core.OpenAccessReviewCampaign
		// performs NO authorization of its own (matrix core_refusal:"none" — opening is
		// deliberately NOT human-gated so the scheduler can auto-open overdue campaigns),
		// so with the router gate gone REST lets any authenticated principal open a
		// recertification campaign, over-allowing every principal the roles.assign@project
		// model rule denies. This is the clean router-gate differential the binding checks.
		name:           "access-review-campaign-open-router-gate-removed",
		file:           "server/http/router.go",
		anchor:         `r.With(customMiddleware.RequireScopedPermission(permRolesAssign, projectScope)).Post("/projects/{id}/access-review/campaigns", catalogHandler.OpenAccessReviewCampaign)`,
		repl:           `r.Post("/projects/{id}/access-review/campaigns", catalogHandler.OpenAccessReviewCampaign) // PLANT: router gate removed`,
		op:             "access-review.campaign.open",
		minUnexplained: 10,
	},
	{
		// V8: removes the risk-exception create router gate (RequirePermission
		// system.write@global). core.CreateRiskException performs no permission check
		// (matrix core_refusal:"none"; it enforces only human-only + a bounded sunset +
		// the SoD-live-violation check for category=="sod"), so with the router gate gone
		// REST lets any authenticated HUMAN file a governed risk acceptance, over-allowing
		// every principal the system.write@global model rule denies. (Machine actors stay
		// refused by core's human-only rule, so the over-allows are the human cases.)
		name:           "riskexception-create-router-gate-removed",
		file:           "server/http/router.go",
		anchor:         `r.With(customMiddleware.RequirePermission(permSystemWrite)).Post(pathRiskExceptions, dashboardHandler.CreateRiskException)`,
		repl:           `r.Post(pathRiskExceptions, dashboardHandler.CreateRiskException) // PLANT: router gate removed`,
		op:             "riskexception.create",
		minUnexplained: 10,
	},
	{
		// V5b area 1: removes the ENVIRONMENT clause from userPrincipalPermissionSQL
		// — the predicate core.Authorize resolves through
		// (ResolveUserPermissionAt) that makes a role grant scoped to
		// environment E apply only
		// when the check's target environment is E (the exact shape INV-CORE-15
		// and #2857 turned on: a grant at {project, env X} must not satisfy a
		// check in a different environment). With the clause gone, an
		// environment-scoped grant becomes an all-environments wildcard, so a
		// principal granted secrets.read ONLY in prod can read the staging2 secret
		// of the same project — core, REST and gRPC all allow it (all resolve
		// through this one query), and the model, which still matches the
		// environment, denies: a transport-allows-over-model-denies case no waiver
		// absorbs ("unexplained"). The cross-environment grants the sweep offers
		// (envVariations) are what expose it; a clean sweep records none.
		name:           "env-scope-clause-removed",
		file:           "internal/storage/store/local_principal_permission.go",
		anchor:         "   AND (user_roles.environment_id = 0 OR (user_roles.environment_id = ? AND environments.id IS NOT NULL AND environments.deleted_at IS NULL))",
		repl:           "   AND (user_roles.environment_id = ? OR 1 = 1) /* PLANT: env-scope clause removed */",
		op:             "secret.read.env",
		minUnexplained: 2,
	},
	{
		// V8b: removes the risk-exception APPROVE router gate (RequirePermission
		// system.write@global). core.ApproveRiskException performs no permission check
		// (its core leg is coreGateExcluded; beyond the inactive-actor refusal of #4546
		// it enforces only the dual-control business rules —
		// pending-state, human-only, creator!=approver, SoD re-validation), none of which
		// bite for the fixture's probed principals (the exception is pending in every
		// fresh leg, created by a dedicated non-probed user, and machines are model-denied
		// before human-only could matter). So with the router gate gone REST lets any
		// authenticated HUMAN approve a governed risk acceptance, over-allowing every
		// principal the system.write@global model rule denies. The clean router-gate
		// differential the binding checks.
		name:           "riskexception-approve-router-gate-removed",
		file:           "server/http/router.go",
		anchor:         `r.With(customMiddleware.RequirePermission(permSystemWrite)).Post("/risk-exceptions/{id}/approve", dashboardHandler.ApproveRiskException)`,
		repl:           `r.Post("/risk-exceptions/{id}/approve", dashboardHandler.ApproveRiskException) // PLANT: router gate removed`,
		op:             "riskexception.approve",
		minUnexplained: 10,
	},
	{
		// V5EXT: removes the risk-exception DELETE core gate (creator-OR-admin-tier).
		// Here the ROUTER's system.write@global gate is redundant with core (an admin-tier
		// principal necessarily holds system.write), so the LOAD-BEARING gate is core's own
		// creator-or-admin check, not the router. With it gone, core revokes for any actor
		// that passes input validation, so a custom principal holding system.write@global
		// but NO admin role — which passes the router but the model's globalAdminRole rule
		// denies — is over-allowed on BOTH the core leg and the REST leg (REST relies on
		// core for the real decision): a transport-allows-over-model-denies case no waiver
		// absorbs. Principals WITHOUT system.write stay refused by the router (a core-only
		// over-allow, "unexplained" too since known-04 was removed), so the unexplained
		// cases include at least the system.write holders that are not admin-tier.
		name: "riskexception-delete-core-gate-removed",
		file: "internal/core/risk_exceptions.go",
		anchor: "\tif actorID != e.CreatedBy && !isAdminTier {\n" +
			"\t\tc.writeAuditEventFailed(ctx, EventRiskExceptionRevoked, actorPtr(actorID), nil, \"\",\n" +
			"\t\t\tfmt.Sprintf(\"risk exception %d revoke DENIED: actor %d is neither the creator (%d) nor an admin-tier principal\", id, actorID, e.CreatedBy))\n" +
			"\t\treturn wrapRiskExceptionPermissionDenied(fmt.Errorf(\"%s: %s\", i18n.T(\"ErrorPermissionDenied\", nil),\n" +
			"\t\t\t\"only the creating admin or an admin-tier principal may revoke this risk exception\"))\n\t}\n",
		repl:           "\t_ = isAdminTier // PLANT: creator-or-admin gate removed\n",
		op:             "riskexception.delete",
		minUnexplained: 2,
	},
	{
		// V5EXT: removes the break-glass REVOKE REST router gate (RequireScopedPermission
		// roles.assign@project), keeping the gRPC interceptor's identical gate. core.RevokeBreakGlass
		// performs no permission check (core leg coreGateExcluded), so with the REST gate gone
		// REST lets any authenticated principal revoke an activation, while gRPC still refuses
		// the same principal: REST allows what gRPC and the roles.assign@project model rule deny —
		// a transport-disagreement no waiver absorbs.
		name:           "breakglass-revoke-rest-gate-removed",
		file:           "server/http/router.go",
		anchor:         `r.With(customMiddleware.RequireScopedPermission(permRolesAssign, projectScope)).Post("/projects/{id}/break-glass/{activationId}/revoke", catalogHandler.RevokeBreakGlass)`,
		repl:           `r.Post("/projects/{id}/break-glass/{activationId}/revoke", catalogHandler.RevokeBreakGlass) // PLANT: REST gate removed`,
		op:             "breakglass.revoke",
		minUnexplained: 5,
	},
	{
		// V5EXT2: removes the access-review ATTEST REST router gate
		// (RequireScopedPermission roles.read@project).
		// core.AttestAccessReviewGrant does NOT re-check the permission gate
		// (coreGateExcluded, humanOnly). With the gate gone, any authenticated
		// human that passes reviewer-independence can attest a grant, over-
		// allowing principals the roles.read@project model rule denies.
		name:           "accessreview-attest-router-gate-removed",
		file:           "server/http/router.go",
		anchor:         `r.With(customMiddleware.RequireScopedPermission(permRolesRead, projectScope)).Post("/projects/{id}/access-review/attest", catalogHandler.AttestProjectAccessReview)`,
		repl:           `r.Post("/projects/{id}/access-review/attest", catalogHandler.AttestProjectAccessReview) // PLANT: REST gate removed`,
		op:             "accessreview.attest",
		minUnexplained: 2,
	},
	{
		// V5EXT2: removes the access-review REVOKE REST router gate
		// (RequireScopedPermission roles.assign@project).
		// core.RevokeAccessReviewGrant does NOT re-check the permission gate
		// (coreGateExcluded, humanOnly). With the gate gone, any authenticated
		// human that passes reviewer-independence can revoke a grant, over-
		// allowing principals the roles.assign@project model rule denies.
		name:           "accessreview-revoke-router-gate-removed",
		file:           "server/http/router.go",
		anchor:         `r.With(customMiddleware.RequireScopedPermission(permRolesAssign, projectScope)).Post("/projects/{id}/access-review/revoke", catalogHandler.RevokeProjectAccessReview)`,
		repl:           `r.Post("/projects/{id}/access-review/revoke", catalogHandler.RevokeProjectAccessReview) // PLANT: REST gate removed`,
		op:             "accessreview.revoke",
		minUnexplained: 2,
	},
	{
		// V5EXT2: removes the campaign DECIDE REST router gate
		// (RequireScopedPermission roles.assign@project).
		// core.DecideAccessReviewItem does NOT re-check the permission gate
		// (coreGateExcluded, humanOnly). With the gate gone, any authenticated
		// human on the campaign project can decide an item, over-allowing
		// principals the roles.assign@campaignProject model rule denies.
		name:           "campaign-decide-router-gate-removed",
		file:           "server/http/router.go",
		anchor:         `r.With(customMiddleware.RequireScopedPermission(permRolesAssign, projectScope)).Post("/projects/{id}/access-review/campaigns/{campaignId}/items/{itemId}/decide", catalogHandler.DecideAccessReviewCampaignItem)`,
		repl:           `r.Post("/projects/{id}/access-review/campaigns/{campaignId}/items/{itemId}/decide", catalogHandler.DecideAccessReviewCampaignItem) // PLANT: REST gate removed`,
		op:             "campaign.decide",
		minUnexplained: 2,
	},
	{
		// V5EXT2: removes the campaign CLOSE REST router gate
		// (RequireScopedPermission roles.assign@project).
		// core.CloseAccessReviewCampaign enforces no permission gate of its own
		// (core leg coreGateExcluded). With the router gate gone,
		// REST lets any authenticated principal close a fully-decided campaign,
		// over-allowing principals the roles.assign@campaignProject model rule
		// denies — a clean router-gate differential.
		name:           "campaign-close-router-gate-removed",
		file:           "server/http/router.go",
		anchor:         `r.With(customMiddleware.RequireScopedPermission(permRolesAssign, projectScope)).Post("/projects/{id}/access-review/campaigns/{campaignId}/close", catalogHandler.CloseAccessReviewCampaign)`,
		repl:           `r.Post("/projects/{id}/access-review/campaigns/{campaignId}/close", catalogHandler.CloseAccessReviewCampaign) // PLANT: REST gate removed`,
		op:             "campaign.close",
		minUnexplained: 2,
	},
	{
		// V5EXT2: removes the break-glass REVIEW roles.assign gate from the REST
		// router (retains BlockWhenImpersonating). core.ReviewBreakGlass does NOT
		// re-check the permission gate (coreGateExcluded, humanOnly). With the
		// gate gone, any authenticated human that passes the self-review-
		// independence and human-only checks can review a concluded activation,
		// over-allowing principals the roles.assign@project model rule denies.
		name:           "breakglass-review-router-gate-removed",
		file:           "server/http/router.go",
		anchor:         `r.With(customMiddleware.BlockWhenImpersonating, customMiddleware.RequireScopedPermission(permRolesAssign, projectScope)).Post("/projects/{id}/break-glass/{activationId}/review", catalogHandler.ReviewBreakGlass)`,
		repl:           `r.With(customMiddleware.BlockWhenImpersonating).Post("/projects/{id}/break-glass/{activationId}/review", catalogHandler.ReviewBreakGlass) // PLANT: roles.assign gate removed`,
		op:             "breakglass.review",
		minUnexplained: 2,
	},
	{
		// Stage 3 (V5EXT8): removes the impersonation.start REST router gate
		// (RequirePermission("users.impersonate")). core.StartImpersonation performs
		// no RBAC permission check (core_refusal:"none"; it enforces session-auth and
		// the admin-rank ceiling only). With the gate gone, non-admin named principals
		// pass the route and reach requireEqualOrGreaterAdminAuthority, which fails
		// (fixture u-target holds project_viewer@A and @B; every non-admin lacks @B
		// coverage) → HTTP 500 → REST=Other. The model (globalPerms:users.impersonate)
		// denies them → mapping-gap:other-where-model-denies:REST → "unexplained".
		name: "impersonation-start-rest-gate-removed",
		file: "server/http/router.go",
		anchor: "\t\tr.With(customMiddleware.RequirePermission(\"users.impersonate\")).\n" +
			"\t\t\tPost(\"/admin/impersonate\", impersonationHandler.Start)",
		repl:           "\t\tr.Post(\"/admin/impersonate\", impersonationHandler.Start) // PLANT: REST gate removed",
		op:             "impersonation.start",
		minUnexplained: 3,
	},
	{
		// Stage 3 (V5EXT9): removes the impersonation-session check from
		// EndImpersonation. Without it, any authenticated user's regular session is
		// accepted — the handler returns 200 (Allowed). The model
		// (impersonatingSession:true) denies all non-impersonating sessions →
		// O2:allowed-but-model-denies:REST → "unexplained". The anchor covers the nil
		// check and the dereference so the replacement avoids a nil-pointer panic on
		// the subsequent *session.ImpersonatedBy read.
		name: "impersonation-end-session-check-removed",
		file: "internal/core/impersonation.go",
		anchor: "\tif session.ImpersonatedBy == nil {\n" +
			"\t\treturn 0, fmt.Errorf(\"not an impersonation session\")\n" +
			"\t}\n" +
			"\tadminID := *session.ImpersonatedBy\n",
		repl: "\tvar adminID uint // PLANT: impersonation session check removed\n" +
			"\tif session.ImpersonatedBy != nil {\n" +
			"\t\tadminID = *session.ImpersonatedBy\n" +
			"\t}\n",
		op:             "impersonation.end",
		minUnexplained: 3,
	},
	{
		// Stage 3 (V5EXT9): swallows DeleteWebAuthnCredential's requireReauth error so
		// a 400/PreconditionFailed becomes a 200 for principals without MFA enabled.
		// With the error swallowed, the REST leg returns 200 (Allowed) where the model
		// says PreconditionFailed — an O2:allowed-but-model-precondition-fails
		// disagreement the strict sweep catches.
		name: "webauthn-delete-credential-error-swallowed",
		file: "server/http/handlers/webauthn.go",
		anchor: "\terr = h.coreService.DeleteWebAuthnCredential(r.Context(), userCtx.UserID, uint(id), proof)\n" +
			"\th.settleCredentialCheck(r, att, userCtx, \"webauthn_delete\", err)\n" +
			"\tif err != nil {\n" +
			"\t\th.writeWebAuthnErr(w, err)\n" +
			"\t\treturn\n" +
			"\t}\n" +
			"\tsendSuccess(w, map[string]any{\"id\": id, \"deleted\": true}, \"Passkey removed.\")\n",
		repl: "\terr = h.coreService.DeleteWebAuthnCredential(r.Context(), userCtx.UserID, uint(id), proof)\n" +
			"\th.settleCredentialCheck(r, att, userCtx, \"webauthn_delete\", err)\n" +
			"\t_ = err // PLANT: Stage 3 — 400 swallowed → 200\n" +
			"\tsendSuccess(w, map[string]any{\"id\": id, \"deleted\": true}, \"Passkey removed.\")\n",
		op:             "webauthn.deleteCredential",
		minUnexplained: 2,
	},
	{
		// Stage 4 (V5EXT8): removes the admin-role check from CancelMFAReset. The
		// router gate (RequirePermission users.write@global) is WEAKER than core's
		// isGlobalAdminRoleName check (HARDENING-V5EXT8-1). With the core check gone,
		// the curated pkCustom principal holding users.write@global but no admin role
		// passes BOTH the route gate AND core, over-allowing what the globalAdminRole
		// model rule denies: O2:allowed-but-model-denies:REST → "unexplained". The
		// curated variation {pkCustom, users.write@global} is what exposes it.
		name: "mfareset-cancel-core-gate-removed",
		file: "internal/core/mfa_reset.go",
		anchor: "\tif actorIsMachine || actorID == 0 {\n" +
			"\t\treturn ErrMFAResetAdminRequired\n" +
			"\t}\n" +
			"\trole, err := c.isGlobalAdminRoleName(ctx, actorID)\n" +
			"\tif err != nil {\n" +
			"\t\treturn fmt.Errorf(\"check admin role: %w\", err)\n" +
			"\t}\n" +
			"\tif role == \"\" {\n" +
			"\t\treturn ErrMFAResetAdminRequired\n" +
			"\t}",
		repl:           "\t_ = actorIsMachine // PLANT: MFA-reset admin-role check removed",
		op:             "mfaReset.cancel",
		minUnexplained: 1,
	},
}, fixRegressionPlants...)

// fixRegressionPlants revert, one each, the authorization fixes merged after
// the harness's first findings, so every fix keeps a differential case that is
// red without it. Each replacement restores the pre-fix behaviour of the
// current code (not a historical copy of the file), and its floor is set
// below the count measured at introduction (AUTHZDIFF-TAILS-1).
//
// Not planted: #3983 (the system_viewer baseline ceiling on user creation).
// Every fixture user is created holding that baseline, so no principal can
// tell the check's absence apart; a custom principal without the baseline
// would be needed first.
var fixRegressionPlants = []plant{
	{
		// #3986: REST AddProjectMember no longer tags a machine actor as its own
		// granter, so core refuses every machine (an over-denial; 6 cases at
		// introduction: machines holding every permission the grant needs).
		name:           "fix-3986-member-add-self-granter-tag-removed",
		file:           "server/http/handlers/project_members.go",
		anchor:         "\t\tctx = core.WithSelfMachineGranter(ctx, userCtx.PrincipalID())\n\t}\n\tif err := h.coreService.AddProjectMember(",
		repl:           "\t\t// PLANT: #3986 reverted\n\t}\n\tif err := h.coreService.AddProjectMember(",
		op:             "member.add",
		minUnexplained: 5,
	},
	{
		// #3987: gRPC DeleteUser without the /users route group's read gate
		// (26 cases at introduction: users.delete without users.read, globally).
		name: "fix-3987-user-read-gate-removed",
		file: "server/grpc/services/user_service.go",
		anchor: "\tif err := authorizeGlobalMutation(ctx, s.core, actor, \"users.read\", \"users.delete\"); err != nil {\n" +
			"\t\treturn nil, err\n\t}\n",
		repl: "\tif err := authorizeGlobal(ctx, s.core, actor, \"users.delete\"); err != nil { // PLANT: #3987 reverted\n" +
			"\t\treturn nil, err\n\t}\n",
		op:             "user.delete",
		minUnexplained: 20,
	},
	{
		// #3990 (and FU-OWNERSHIP-1, which made the check unconditional): a
		// role set on an existing member is not judged against the granter
		// ceiling, so a machine without roleName's permissions passes (250
		// cases at introduction).
		name: "fix-3990-setrole-ceiling-removed",
		file: "internal/core/project_members.go",
		anchor: "\t// role or, for a machine, an untagged relay's way past roles.assign (#3990).\n" +
			"\tif err := c.requireGranterHoldsRolePermissions(ctx, actorID, role.ID, scope, actorIsMachine); err != nil {\n" +
			"\t\treturn err\n\t}\n",
		repl:           "\t// PLANT: #3990 reverted\n",
		op:             "member.setrole",
		minUnexplained: 100,
	},
	{
		// #3993: a machine issuing a token for a peer is not held to the
		// peer's permissions. Only 2 cases at introduction (a machine holding
		// roles.assign@A but not every permission of the target machine's
		// role), hence the floor of 2.
		name: "fix-3993-machine-target-ceiling-removed",
		file: "internal/core/authz.go",
		anchor: "\tif actorType == ActorTypeMachine && machineID != 0 {\n" +
			"\t\treturn c.requireMachineActorHoldsTargetPermissions(ctx, principalID, machineID)\n\t}\n",
		repl:           "\t// PLANT: #3993 reverted\n",
		op:             "machine.token.issue",
		minUnexplained: 2,
	},
	{
		// #4332 (fuzz-corpus#91): a USER issuing a token for a machine is not
		// held to that machine's permissions — the same hole #3993 closed for
		// machine callers, re-opened for users (false positive f1be67fcde954c04:
		// a user with {secrets.read,secrets.delete,roles.assign} minting a token
		// for a project_auditor machine it does not fully cover). Reverting the
		// user branch makes the model over-allow where core/REST/gRPC deny.
		name: "fix-4332-user-target-ceiling-removed",
		file: "internal/core/authz.go",
		anchor: "\tif actorType == ActorTypeUser && machineID != 0 {\n" +
			"\t\t// A user is held to the same rule (INV-CORE-01: no authority a\n" +
			"\t\t// caller does not hold). A user with roles.assign at the project but\n" +
			"\t\t// without the target's permissions could otherwise mint a token for a\n" +
			"\t\t// peer carrying them and act as that peer. A global admin holds\n" +
			"\t\t// every permission, so the check passes for it without a special case.\n" +
			"\t\treturn c.requireActorHoldsTargetPermissions(ctx, ActorTypeUser, principalID, machineID)\n\t}\n",
		repl: "\t// PLANT: #4332 reverted\n",
		op:   "machine.token.issue",
		// 8 unexplained cases at introduction (the custom-role user across the
		// sweep's mask/scope/route variations that leave it short of the target
		// machine's project_auditor bundle); control sweep without the plant: 0.
		minUnexplained: 8,
	},
	{
		// #4332 (fuzz-corpus#120, HF3): a USER caller authenticated by a RESTRICTED
		// PAT is refused the mint outright, because a minted kx_machine_ token is
		// unrestricted/non-expiring and would carry NONE of the PAT's restrictions
		// (project/environment/permissions/CIDR) — a one-call escape, the
		// counterpart of PAT-GUARD-1. Reverting the refusal lets pkPATFull (a PAT
		// whose owner is project_admin at A and B, fully covering the target
		// machine's project_auditor role and holding roles.assign, with the PAT
		// confined to a permission allowlist that still Allows the roles.assign
		// gate) pass the gate AND the privilege-ceiling check, so core/REST/gRPC
		// all MINT the token where the model denies on `if p.pat != nil`.
		//
		// Exactly the pkPATFull named principal reaches this: it is the only
		// fixture PAT that passes the roles.assign gate and fully covers a target
		// machine. pkPAT (restricted to secrets.read@A) still fails the gate with
		// or without this plant, and non-PAT callers are untouched (the refusal is
		// user-with-PAT only). 2 cases at introduction (targets A and B, each
		// across all three layers); control sweep without the plant: 0.
		name: "fix-4332-pat-refusal-removed",
		file: "internal/core/machine_token.go",
		anchor: "\tif ceilingType == ActorTypeUser && patRestrictionFromContext(ctx) != nil {\n" +
			"\t\treturn nil, fmt.Errorf(\"%w: a restricted personal access token cannot issue machine tokens, because the token would carry none of its restrictions\", ErrMachinePrivilegeCeilingDenied)\n\t}\n",
		repl:           "\t// PLANT: #4332 restricted-PAT refusal reverted\n",
		op:             "machine.token.issue",
		minUnexplained: 2,
	},
	{
		// Account-state precondition vocabulary (#4525). mfa.disable's handler
		// answers 200 for an account whose MFA is not enabled, where the model says
		// PreconditionFailed: REST allows what the model refuses. The 400 mapping
		// (restOutcome -> PreconditionFailed) and the model's accountState ops must
		// not hide an over-allow behind the old "400 is Other" waiver; no waiver
		// absorbs it.
		name: "mfa-disable-precondition-answers-200",
		file: "server/http/handlers/mfa.go",
		anchor: "\tsendError(w, \"Error\", msg, http.StatusBadRequest, nil)\n}\n\n" +
			"// reauthFaultMessage",
		repl: "\tif msg == \"MFA is not enabled\" { // PLANT: precondition answered 200\n" +
			"\t\tsendSuccess(w, map[string]any{\"mfa_enabled\": false}, \"MFA disabled\")\n\t\treturn\n\t}\n" +
			"\tsendError(w, \"Error\", msg, http.StatusBadRequest, nil)\n}\n\n" +
			"// reauthFaultMessage",
		op:             "mfa.disable",
		minUnexplained: 5,
	},
	{
		// Same handler, other direction: an unmet precondition answered 403 where the
		// model says PreconditionFailed (mfa.activate, no pending enrolment). 403 is
		// Denied, not PreconditionFailed, so authorization and precondition stay
		// distinguishable: a gate that starts refusing here is a divergence.
		name: "mfa-activate-precondition-answers-403",
		file: "server/http/handlers/mfa.go",
		anchor: "\tsendError(w, \"Error\", msg, http.StatusBadRequest, nil)\n}\n\n" +
			"// reauthFaultMessage",
		repl: "\tif msg == \"no pending MFA enrolment; begin enrolment first\" { // PLANT: precondition answered 403\n" +
			"\t\tsendError(w, \"Forbidden\", msg, http.StatusForbidden, nil)\n\t\treturn\n\t}\n" +
			"\tsendError(w, \"Error\", msg, http.StatusBadRequest, nil)\n}\n\n" +
			"// reauthFaultMessage",
		op:             "mfa.activate",
		minUnexplained: 5,
	},
}

func TestPlantsAreDetected(t *testing.T) {
	if os.Getenv("AUTHZDIFF_PLANTS") == "" {
		t.Skip("set AUTHZDIFF_PLANTS=1 to run the planted-defect self-test (slow; CI job authzdiff-plants)")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	for _, pl := range plants {
		t.Run(pl.name, func(t *testing.T) {
			orig := filepath.Join(root, pl.file)
			src, err := os.ReadFile(orig)
			if err != nil {
				t.Fatal(err)
			}
			if n := strings.Count(string(src), pl.anchor); n != 1 {
				t.Fatalf("plant anchor drifted: found %d times in %s (want 1) — re-point this plant at the current code", n, pl.file)
			}
			plantedSrc := strings.Replace(string(src), pl.anchor, pl.repl, 1)
			if pl.alsoAnchor != "" {
				if n := strings.Count(plantedSrc, pl.alsoAnchor); n != 1 {
					t.Fatalf("plant second anchor drifted: found %d times in %s (want 1) — re-point this plant at the current code", n, pl.file)
				}
				plantedSrc = strings.Replace(plantedSrc, pl.alsoAnchor, pl.alsoRepl, 1)
			}
			dir := t.TempDir()
			patched := filepath.Join(dir, filepath.Base(pl.file))
			if err := os.WriteFile(patched, []byte(plantedSrc), 0o600); err != nil {
				t.Fatal(err)
			}
			ov, _ := json.Marshal(map[string]any{"Replace": map[string]string{orig: patched}})
			overlay := filepath.Join(dir, "overlay.json")
			if err := os.WriteFile(overlay, ov, 0o600); err != nil {
				t.Fatal(err)
			}

			bucket := pl.wantBucket()
			planted := childSweep(t, pl.op, overlay, bucket)
			clean := childSweep(t, pl.op, "", bucket)
			if clean.matched != 0 {
				t.Fatalf("control sweep of %s WITHOUT the plant already has %d %s cases: fix those first", pl.op, clean.matched, bucket)
			}
			if planted.matched < pl.minUnexplained {
				t.Errorf("plant %s: %d %s cases on %s, want >= %d — the harness stopped detecting it", pl.name, planted.matched, bucket, pl.op, pl.minUnexplained)
			}
			if len(planted.otherOps) > 0 {
				t.Errorf("plant %s: %s cases on ops other than %s: %v", pl.name, bucket, pl.op, planted.otherOps)
			}
			t.Logf("plant %s: %d %s cases, all on %s (control: 0)", pl.name, planted.matched, bucket, pl.op)
		})
	}
}

type childResult struct {
	matched  int // results in the requested bucket
	otherOps []string
}

// childSweep runs TestAuthzDiffSweep for one op in a child `go test`, with an
// overlay when given, and counts its JSONL results in bucket.
func childSweep(t *testing.T, op, overlay, bucket string) childResult {
	t.Helper()
	out := filepath.Join(t.TempDir(), "res.jsonl")
	args := []string{"test", "-count=1", "-run", "^TestAuthzDiffSweep$", "-timeout", "20m"}
	if overlay != "" {
		args = append(args, "-overlay", overlay)
	}
	args = append(args, ".")
	cmd := exec.Command("go", args...)
	// GOFLAGS is passed through (the parent's harness flags such as -p, -trimpath
	// and -ldflags=-w keep the child on the same build-cache keys, without
	// debug-symbol links). It used to be cleared with no recorded reason.
	cmd.Env = append(os.Environ(), "GOFLAGS="+os.Getenv("GOFLAGS"), "AUTHZDIFF_SWEEP=1", "AUTHZDIFF_OPS="+op, "AUTHZDIFF_OUT="+out,
		"AUTHZDIFF_STRICT=", "AUTHZDIFF_PLANTS=")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child sweep (overlay=%q) failed: %v\n%s", overlay, err, tail(string(b), 40))
	}
	f, err := os.Open(out)
	if err != nil {
		t.Fatalf("child results: %v", err)
	}
	defer func() { _ = f.Close() }()
	var res childResult
	seen := map[string]bool{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var r struct {
			Op     string `json:"op"`
			Bucket string `json:"bucket"`
		}
		if json.Unmarshal(sc.Bytes(), &r) != nil || r.Bucket != bucket {
			continue
		}
		res.matched++
		if r.Op != op && !seen[r.Op] {
			seen[r.Op] = true
			res.otherOps = append(res.otherOps, r.Op)
		}
	}
	return res
}

func tail(s string, n int) string {
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
