package faultops

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/keyorixhq/keyorix/internal/connect"
	"github.com/keyorixhq/keyorix/internal/core"
	pb "github.com/keyorixhq/keyorix/server/proto/pb"
)

// Connect ref-grants (ADR-045): REST POST / DELETE /api/v1/connect/ref-grants and gRPC
// ConnectService.CreateRefGrant / DeleteRefGrant (CORE-ERRORS-TAILS-1 item 3, #5335).
//
// The audit rule (core.CreateConnectRefGrant, core.DeleteConnectRefGrant):
//   - a create always fails closed (#5067: even the connector's first grant widens
//     delegation), so a refused audit row leaves no grant and answers 503 / Unavailable;
//   - a delete that leaves the connector another grant narrows access (a revocation):
//     never blocked by the audit log, its connect.ref_grant_delete row written or
//     queued exactly once;
//   - deleting the connector's LAST grant unscopes it (widens), so it fails closed
//     (refGrantLastDeleteOp, driven by connect_ref_grants_audit_test.go).
//
// The world has no connector; Setup wires a static in-process one into this
// iteration's core (rebuilt on every reset, see newWorldCore), project scope (a
// platform-scoped connector refuses grants). Nothing is dialed.
const (
	refGrantConnector = "fuzz-grants"
	refGrantPrefix    = "app/"

	restCreateRefGrantKey = "REST POST /api/v1/connect/ref-grants"
	restDeleteRefGrantKey = "REST DELETE /api/v1/connect/ref-grants/{id}"
	grpcCreateRefGrantKey = "GRPC keyorix.v1.ConnectService.CreateRefGrant"
	grpcDeleteRefGrantKey = "GRPC keyorix.v1.ConnectService.DeleteRefGrant"
)

func wireRefGrantConnector(w *faultWorld) {
	w.core.SetConnectManager(connect.NewManager([]connect.Connector{staticConnector{name: refGrantConnector, val: "unused"}}))
	w.core.SetConnectOwnership(map[string]core.ConnectOwnership{refGrantConnector: {Scope: "project"}})
}

// createRefGrantForFuzz adds a grant through the REST route (setup runs unfaulted).
func createRefGrantForFuzz(ctx context.Context, w *faultWorld, roleID uint, prefix string) (uint, error) {
	st, body, err := httpJSON(ctx, w, http.MethodPost, "/api/v1/connect/ref-grants", map[string]any{
		"role_id": roleID, "connector": refGrantConnector, "ref_prefix": prefix,
	})
	if err != nil {
		return 0, err
	}
	if st/100 != 2 {
		return 0, fmt.Errorf("setup CreateRefGrant: HTTP %d: %s", st, body)
	}
	var decoded struct {
		Data struct {
			ID uint `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &decoded); err != nil || decoded.Data.ID == 0 {
		return 0, fmt.Errorf("decoding CreateRefGrant response: %w (body=%s)", err, body)
	}
	return decoded.Data.ID, nil
}

type refGrantState struct {
	roleID uint
	// grantIDs are the grants Setup created; a delete op removes the first.
	grantIDs []uint
}

// refGrantSetup wires the connector, makes a role and seeds grants of it.
func refGrantSetup(grants int) func(context.Context, *faultWorld) (any, error) {
	return func(ctx context.Context, w *faultWorld) (any, error) {
		wireRefGrantConnector(w)
		roleID, err := createRoleForFuzz(ctx, w)
		if err != nil {
			return nil, err
		}
		s := &refGrantState{roleID: roleID}
		for i := range grants {
			id, err := createRefGrantForFuzz(ctx, w, roleID, fmt.Sprintf("%s%d/", refGrantPrefix, i))
			if err != nil {
				return nil, err
			}
			s.grantIDs = append(s.grantIDs, id)
		}
		return s, nil
	}
}

func grpcOpResult(err error) opResult {
	if err != nil {
		return opResult{Success: false, Detail: status.Convert(err).Code().String() + ": " + err.Error()}
	}
	return opResult{Success: true, Detail: codes.OK.String()}
}

func restCreateRefGrantExec(ctx context.Context, w *faultWorld, state any) (opResult, error) {
	st, body, err := httpJSON(ctx, w, http.MethodPost, "/api/v1/connect/ref-grants", map[string]any{
		"role_id": state.(*refGrantState).roleID, "connector": refGrantConnector, "ref_prefix": refGrantPrefix + "new/",
	})
	if err != nil {
		return opResult{}, err
	}
	return httpResult(st, body), nil
}

func restDeleteRefGrantExec(ctx context.Context, w *faultWorld, state any) (opResult, error) {
	st, body, err := httpJSON(ctx, w, http.MethodDelete, fmt.Sprintf("/api/v1/connect/ref-grants/%d", state.(*refGrantState).grantIDs[0]), nil)
	if err != nil {
		return opResult{}, err
	}
	return httpResult(st, body), nil
}

func grpcCreateRefGrantExec(ctx context.Context, w *faultWorld, state any) (opResult, error) {
	_, err := pb.NewConnectServiceClient(w.grpcConn).CreateRefGrant(w.grpcCtx, &pb.CreateConnectRefGrantRequest{
		RoleId: uint32(state.(*refGrantState).roleID), Connector: refGrantConnector, RefPrefix: refGrantPrefix + "new/",
	})
	return grpcOpResult(err), nil
}

func grpcDeleteRefGrantExec(ctx context.Context, w *faultWorld, state any) (opResult, error) {
	_, err := pb.NewConnectServiceClient(w.grpcConn).DeleteRefGrant(w.grpcCtx, &pb.DeleteConnectRefGrantRequest{
		Id: uint32(state.(*refGrantState).grantIDs[0]),
	})
	return grpcOpResult(err), nil
}

// refGrantLastDeleteOp is the widening delete (the connector's only grant), not in
// opCatalog: its key is the delete route's, taken by the revocation scenario below.
func refGrantLastDeleteOp(key string, exec func(context.Context, *faultWorld, any) (opResult, error)) operation {
	return operation{Key: key, Setup: refGrantSetup(1), Execute: exec}
}

func init() {
	registerOps("connect_ref_grants",
		operation{Key: restCreateRefGrantKey, Setup: refGrantSetup(0), Execute: restCreateRefGrantExec},
		// Two grants, so deleting one leaves the connector scoped: the revocation direction.
		operation{Key: restDeleteRefGrantKey, Setup: refGrantSetup(2), Execute: restDeleteRefGrantExec},
		operation{Key: grpcCreateRefGrantKey, Setup: refGrantSetup(0), Execute: grpcCreateRefGrantExec},
		operation{Key: grpcDeleteRefGrantKey, Setup: refGrantSetup(2), Execute: grpcDeleteRefGrantExec},
	)
	registerOverrides("connect_ref_grants", map[string]overrideEntry{
		restCreateRefGrantKey: {StatusFuzzed, "opCatalog[connect_ref_grants] — ops_connect_ref_grants_test.go"},
		restDeleteRefGrantKey: {StatusFuzzed, "opCatalog[connect_ref_grants] — ops_connect_ref_grants_test.go"},
		grpcCreateRefGrantKey: {StatusFuzzed, "opCatalog[connect_ref_grants] — ops_connect_ref_grants_test.go"},
		grpcDeleteRefGrantKey: {StatusFuzzed, "opCatalog[connect_ref_grants] — ops_connect_ref_grants_test.go"},
	})

	// Creates fail closed (AUDIT-TX-3 list); non-last deletes are owed revocations.
	auditTx3FailClosedOps = append(auditTx3FailClosedOps, restCreateRefGrantKey, grpcCreateRefGrantKey)
	for _, key := range []string{restDeleteRefGrantKey, grpcDeleteRefGrantKey} {
		owedAuditMoreOps = append(owedAuditMoreOps, key)
		owedAuditExpectedOwedTypes[key] = map[string]int{"connect.ref_grant_delete": 1}
	}
}
