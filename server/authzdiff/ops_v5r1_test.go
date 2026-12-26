package authzdiff

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/keyorixhq/keyorix/internal/core"
	pb "github.com/keyorixhq/keyorix/server/proto/pb"
)

// V5R1 ops (EXTENSION-PLAN.md P2.3 batch R1: secret-disclosure and authority gates,
// deny-first). This file binds the ops of R1 whose gate refuses before any new
// backend, connector or ceremony is needed.
//
// # secret.transfer_ownership (TransferSecretOwnership)
//
// POST /api/v1/secrets/{id}/transfer-ownership, body {"new_owner_id": N}:
//
//	Route:   RequireScopedSecretPermission(permSecretsWrite, "id", core.SecretActionTransferOwner)
//	         (server/http/router.go:826).
//	Core:    TransferSecretOwnership(secretID, newOwnerID, actorID, actorKind)
//	         (internal/core/secret_ownership.go) is STRICTER than the gate: the actor must be the
//	         CURRENT OWNER, or the owner must be gone and the actor hold roles.assign at the secret's
//	         scope; the new owner must differ from the owner, exist, and already hold secrets.write or
//	         secrets.manage at that scope (the new-owner ceiling).
//	Model:   requirement{perms:[secrets.write], scope: project, ownerUserID: admin}, the shape
//	         secret.share and share.update carry: only the owner passes. Fixture secret arg 0 is
//	         admin-owned, so the admin is the one allowed principal; every other principal, including
//	         every holder of secrets.write, is refused by core with a typed permission refusal that
//	         the REST layer maps to 403.
//	Oracles: matrix.json core_refusal="typed", so core is enforced and compared (O1); the model is
//	         compared against REST and core (O2) for arg 0 only (args 1-3 are the owner/share/ACL
//	         fixtures, outside the model: O1 only).
//
// The new owner is the project-admin principal: it holds secrets.write in project A, so the admin's
// own transfer passes the new-owner ceiling there. It holds nothing in project B, so there the
// ceiling refuses even the owner; B is therefore skipped through invalidArg. This is a stated limit:
// the cross-project case for this op is not exercised here.
//
// What this oracle does NOT verify:
//   - the recovery path (ownerless or departed-owner secret, roles.assign at scope): the fixtures
//     have no orphaned secret;
//   - the new-owner ceiling as a separate decision: the new owner is fixed, so only the actor side of
//     the check varies;
//   - that ownership actually moved, that shares were re-stamped, or the audit row (a 2xx is taken as
//     Allowed);
//   - gRPC: the matrix has no gRPC leg for this operation.
func v5r1Ops() []opSpec {
	return []opSpec{
		{
			name: "secret.transfer_ownership", row: "TransferSecretOwnership", targets: projTargets, secretArgs: true,
			// Arg 1 is owned by the viewer, who lacks the route's secrets.write: no principal that can
			// pass the gate is the owner, so there is nothing to compare (same reason as secret.share).
			// Project B: the fixed new owner holds no write there, see the doc comment.
			invalidArg: func(t tgt, a byte) bool { return a == 1 || t == tB },
			req: func(fx *fixtures, t tgt, a byte) requirement {
				return requirement{perms: []string{"secrets.write"}, scope: pid(fx, t), ownerUserID: fx.adminID}
			},
			core: func(ctx context.Context, lg *leg, p *principal, t tgt, a byte) error {
				kind := core.ActorTypeUser
				if p.isMachine() {
					kind = core.ActorTypeMachine
				}
				_, err := lg.c.TransferSecretOwnership(ctx, sec(lg.fx, t, a).id, lg.fx.principals[pkProjAdmin].userID, p.userID, kind)
				return err
			},
			rest: func(fx *fixtures, t tgt, a byte) restReq {
				return restReq{http.MethodPost, fmt.Sprintf("/api/v1/secrets/%d/transfer-ownership", sec(fx, t, a).id),
					map[string]any{"new_owner_id": fx.principals[pkProjAdmin].userID}}
			},
			// No gRPC leg: matrix.json has no grpc row for TransferSecretOwnership.
		},
		{
			// secret.render: POST /api/v1/projects/{id}/secrets/render, body {"template": "${secret:<env>/<name>}"}.
			// Gate: secrets.read at the project (RequireScopedPermission(permSecretsRead, projectScope), plus
			// the denial-audit wrapper). Core RenderSecretTemplate then checks each referenced secret (stageRenderRef:
			// per-secret read access, ACL and share paths included) and gives a denied reference the same
			// not-found shape as a missing one. The reference model is the one secret value reads use:
			// secrets.read at the secret's project; args 1-3 (ACL/share fixtures) are outside the model (O1 only).
			// No gRPC leg: matrix.json has no gRPC row for RenderSecretTemplate.
			name: "secret.render", row: "RenderSecretTemplate", targets: projTargets, secretArgs: true,
			// Args 1-3 (owner, share, ACL fixtures): a principal holding a SHARE or ACL grant but no
			// project-level secrets.read is allowed by core (the share-only path the #G10 note in
			// secret_render.go protects) and refused by the route gate, so core is left out of the
			// comparison (coreGateExcluded); the REST leg and the model still agree (INV-AUTHZDIFF-v5r1-render).
			coreGateExcluded: true,
			req: func(fx *fixtures, t tgt, _ byte) requirement {
				return requirement{perms: []string{"secrets.read"}, scope: pid(fx, t)}
			},
			core: func(ctx context.Context, lg *leg, p *principal, t tgt, a byte) error {
				if p.isMachine() {
					return errNotAuthzLayer // the REST handler passes a machine's user ID 0, which core rejects as input
				}
				_, err := lg.c.RenderSecretTemplate(ctx, renderTemplateFor(sec(lg.fx, t, a)), pid(lg.fx, t), p.userID, p.username, "192.0.2.1", "authzdiff")
				return err
			},
			rest: func(fx *fixtures, t tgt, a byte) restReq {
				return restReq{http.MethodPost, fmt.Sprintf("/api/v1/projects/%d/secrets/render", pid(fx, t)),
					map[string]any{"template": renderTemplateFor(sec(fx, t, a))}}
			},
		},
		{
			// secretaccess.approve / reject: PUT /api/v1/secret-access-requests/{id}. No route gate: the
			// authorization IS core's requireAccessRequestAuthorityAt: admin authority (a role that
			// bypasses permission checks) effective at the request's project, plus the restricted-PAT
			// roles.assign check. A refusal is the uniform "access request not found" (AUTHZ-ORACLE-1).
			name: "secretaccess.approve", row: "ApproveSecretAccessRequest", targets: projTargets,
			req: func(fx *fixtures, t tgt, _ byte) requirement {
				return requirement{perms: []string{"roles.assign"}, scope: pid(fx, t), projectAdminRole: true}
			},
			core: func(ctx context.Context, lg *leg, p *principal, t tgt, _ byte) error {
				_, err := lg.c.ApproveSecretAccessRequest(ctx, lg.fx.proj(byte(t)).secretAccessReqID, p.userID)
				return err
			},
			rest: func(fx *fixtures, t tgt, _ byte) restReq {
				return restReq{http.MethodPut, fmt.Sprintf("/api/v1/secret-access-requests/%d", fx.proj(byte(t)).secretAccessReqID), map[string]any{"action": "approve"}}
			},
		},
		{
			name: "secretaccess.reject", row: "RejectSecretAccessRequest", targets: projTargets,
			req: func(fx *fixtures, t tgt, _ byte) requirement {
				return requirement{perms: []string{"roles.assign"}, scope: pid(fx, t), projectAdminRole: true}
			},
			core: func(ctx context.Context, lg *leg, p *principal, t tgt, _ byte) error {
				_, err := lg.c.RejectSecretAccessRequest(ctx, lg.fx.proj(byte(t)).secretAccessReqID, p.userID, p.machineID, "synthetic")
				return err
			},
			rest: func(fx *fixtures, t tgt, _ byte) restReq {
				return restReq{http.MethodPut, fmt.Sprintf("/api/v1/secret-access-requests/%d", fx.proj(byte(t)).secretAccessReqID), map[string]any{"action": "reject", "reason": "synthetic"}}
			},
		},
		{
			// secretaccess.withdraw: POST /api/v1/secret-access-requests/{id}/withdraw. Requester-only
			// (WithdrawAccessRequest: "not your" is refused); the positive control is the requester.
			name: "secretaccess.withdraw", row: "WithdrawAccessRequest", targets: []tgt{tA}, controlAs: []principalKind{pkRequester},
			req: func(fx *fixtures, t tgt, _ byte) requirement {
				return requirement{scope: pid(fx, t), requesterUserID: fx.requesterIDs[0]}
			},
			core: func(ctx context.Context, lg *leg, p *principal, _ tgt, _ byte) error {
				return lg.c.WithdrawAccessRequest(ctx, lg.fx.A.secretAccessReqID, p.userID)
			},
			rest: func(fx *fixtures, _ tgt, _ byte) restReq {
				return restReq{http.MethodPost, fmt.Sprintf("/api/v1/secret-access-requests/%d/withdraw", fx.A.secretAccessReqID), nil}
			},
		},
		{
			// secretaccess.create: POST /api/v1/secret-access-requests. The handler first reads the secret
			// through GetSecretWithPermissionCheck (uniform 404 on any verdict), then RequestSecretAccess,
			// which checks no permission itself (coreGateExcluded). Model: secrets.read at the project;
			// args 1-3 (owner/share/ACL fixtures) are outside it.
			name: "secretaccess.create", row: "RequestSecretAccess", targets: projTargets, secretArgs: true,
			coreGateExcluded: true,
			req: func(fx *fixtures, t tgt, _ byte) requirement {
				// humanOnly: a machine's user ID 0 never reaches a verdict (REST: uniform 404 from the read check).
				return requirement{perms: []string{"secrets.read"}, scope: pid(fx, t), humanOnly: true}
			},
			core: func(ctx context.Context, lg *leg, p *principal, t tgt, a byte) error {
				if p.isMachine() {
					return errNotAuthzLayer
				}
				_, err := lg.c.RequestSecretAccess(ctx, sec(lg.fx, t, a).id, p.userID, "synthetic")
				return err
			},
			rest: func(fx *fixtures, t tgt, a byte) restReq {
				return restReq{http.MethodPost, "/api/v1/secret-access-requests", map[string]any{"secret_id": sec(fx, t, a).id, "reason": "synthetic"}}
			},
		},
		{
			// dynamic.issue: POST /api/v1/dynamic-secrets/configs/{id}/issue and
			// DynamicSecretService.IssueLease. Gate: secrets.write at the scope of the CONFIG ROW's project
			// (RequireScopedPermission with ScopeFromDynamicSecretConfigParam, router.go; loadConfigScoped
			// in the gRPC service). Core IssueLease refuses with typed errors (core_refusal="typed": an
			// inactive actor, and the ADR-061 A1 agent/MCP rules) but does not re-check secrets.write, so the
			// core leg is excluded from both oracles (coreGateExcluded) and takes part only in
			// TestCoreRefusesSuspendedActor. The harness wires a FakeEngine, so the admin's issue is a real
			// allow.
			name: "dynamic.issue", row: "IssueLease", targets: projTargets, coreGateExcluded: true,
			req: func(fx *fixtures, t tgt, _ byte) requirement {
				return requirement{perms: []string{"secrets.write"}, scope: pid(fx, t)}
			},
			core: func(ctx context.Context, lg *leg, p *principal, t tgt, _ byte) error {
				_, err := lg.c.IssueLease(ctx, lg.fx.proj(byte(t)).dynConfigID, 0, p.userID)
				return err
			},
			rest: func(fx *fixtures, t tgt, _ byte) restReq {
				return restReq{http.MethodPost, fmt.Sprintf("/api/v1/dynamic-secrets/configs/%d/issue", fx.proj(byte(t)).dynConfigID), map[string]any{}}
			},
			grpc: func(ctx context.Context, lg *leg, t tgt, _ byte) error {
				_, err := pb.NewDynamicSecretServiceClient(lg.conn).IssueLease(ctx, &pb.IssueLeaseRequest{ConfigId: uint32(lg.fx.proj(byte(t)).dynConfigID)})
				return err
			},
		},
		{
			// connect.read_secret: POST /api/v1/connect/{name}/secret:read and ConnectService.ReadSecret.
			// Gate: connect.read at global scope (router.go:474; authorizeGlobal in the gRPC service).
			// Core ReadFederatedSecret does not check connect.read (core_refusal="none": the transport
			// enforces it) but does check ownership: a platform connector needs connect.platform.use at
			// global scope (ADR-082 branch 4), refusing with the opaque unknown-connector error.
			name: "connect.read_secret", row: "ReadFederatedSecret", targets: []tgt{tGlobal},
			// coreGateExcluded: core does not re-check connect.read (the transports do), it applies only
			// the ownership rule (connect.platform.use). A principal holding platform.use alone is allowed
			// by core and refused by both transports, so the core leg is recorded but not compared.
			coreGateExcluded: true,
			req: func(*fixtures, tgt, byte) requirement {
				return requirement{perms: []string{"connect.read", "connect.platform.use"}}
			},
			core: func(ctx context.Context, lg *leg, p *principal, _ tgt, _ byte) error {
				kind := core.ActorTypeUser
				if p.isMachine() {
					kind = core.ActorTypeMachine
				}
				_, err := lg.c.ReadFederatedSecret(ctx, kind, p.userID, fakeConnectorName, "ref")
				return err
			},
			rest: func(*fixtures, tgt, byte) restReq {
				return restReq{http.MethodPost, "/api/v1/connect/" + fakeConnectorName + "/secret:read", map[string]any{"ref": "ref"}}
			},
			grpc: func(ctx context.Context, lg *leg, _ tgt, _ byte) error {
				_, err := pb.NewConnectServiceClient(lg.conn).ReadSecret(ctx, &pb.ReadFederatedSecretRequest{Connector: fakeConnectorName, Ref: "ref"})
				return err
			},
		},
	}
}

// renderTemplateFor is a one-reference template for a fixture secret: ref is
// "<project>/<env>/<name>", the template form is ${secret:<env>/<name>}.
func renderTemplateFor(s fixtureSecret) string {
	parts := strings.SplitN(s.ref, "/", 2)
	return "${secret:" + parts[len(parts)-1] + "}"
}
