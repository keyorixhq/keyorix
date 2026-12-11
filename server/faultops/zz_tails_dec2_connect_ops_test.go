package faultops

import (
	"context"
	"fmt"
	"net/http"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/keyorixhq/keyorix/internal/connect"
	"github.com/keyorixhq/keyorix/internal/core"
	pb "github.com/keyorixhq/keyorix/server/proto/pb"
)

// TEST-TAILS-DEC-2 item 2 (#5335): the four Connect ref-grant ops that
// inventory_overrides_test.go still defaulted to StatusPending. Each commits the
// grant row and its audit row in one transaction (core.CreateConnectRefGrant /
// DeleteConnectRefGrant, #4718), so the generic oracles of every fuzz iteration
// (a: error response but state changed, b: success but state unchanged, plus the
// audit-completeness one) are exactly the "no partial commit" assertion.
// TestTailsDec2OpsFaultSweep drives each of them through every storage fault kind.
//
// The world has no connector, so Setup wires a static, project-scoped one (a
// platform-scoped connector refuses ref-grants, #1479). Nothing is dialed.

const (
	tailsConnector = "fuzz-grant-conn"
	tailsGrantRef  = "app/"
)

func wireTailsGrantConnector(w *faultWorld) {
	w.core.SetConnectManager(connect.NewManager([]connect.Connector{staticConnector{name: tailsConnector, val: connectFuzzValue}}))
	w.core.SetConnectOwnership(map[string]core.ConnectOwnership{tailsConnector: {Scope: "project"}})
}

// tailsGRPCResult maps a gRPC call outcome onto the transport-agnostic opResult.
func tailsGRPCResult(err error) (opResult, error) {
	if err != nil {
		return opResult{Success: false, Detail: status.Convert(err).Code().String() + ": " + err.Error()}, nil
	}
	return opResult{Success: true, Detail: codes.OK.String()}, nil
}

type tailsGrantState struct {
	roleID  uint
	grantID uint // the grant a delete op removes; 0 for the create ops
}

// setupTailsGrant wires the connector and a role; withGrants also creates two
// grants on the connector (so deleting one is a revocation, not the connector's
// last-grant widening) and records the first one's id.
func setupTailsGrant(ctx context.Context, w *faultWorld, withGrants bool) (any, error) {
	wireTailsGrantConnector(w)
	roleID, err := createRoleForFuzz(ctx, w)
	if err != nil {
		return nil, err
	}
	st := &tailsGrantState{roleID: roleID}
	if !withGrants {
		return st, nil
	}
	adminID, err := faultAdminUserID(w)
	if err != nil {
		return nil, err
	}
	for _, prefix := range []string{"keep/", tailsGrantRef} {
		g, err := w.core.CreateConnectRefGrant(ctx, adminID, roleID, tailsConnector, prefix, nil)
		if err != nil {
			return nil, fmt.Errorf("setup CreateConnectRefGrant(%q): %w", prefix, err)
		}
		st.grantID = g.ID // the last one created is the one the op deletes
	}
	return st, nil
}

func init() {
	registerOps("zz_tails_dec2",
		operation{
			Key: "REST POST /api/v1/connect/ref-grants",
			Setup: func(ctx context.Context, w *faultWorld) (any, error) {
				return setupTailsGrant(ctx, w, false)
			},
			Execute: func(ctx context.Context, w *faultWorld, state any) (opResult, error) {
				s := state.(*tailsGrantState)
				st, body, err := httpJSON(ctx, w, http.MethodPost, "/api/v1/connect/ref-grants", map[string]any{
					"role_id": s.roleID, "connector": tailsConnector, "ref_prefix": tailsGrantRef,
				})
				if err != nil {
					return opResult{}, err
				}
				return httpResult(st, body), nil
			},
		},
		operation{
			Key: "REST DELETE /api/v1/connect/ref-grants/{id}",
			Setup: func(ctx context.Context, w *faultWorld) (any, error) {
				return setupTailsGrant(ctx, w, true)
			},
			Execute: func(ctx context.Context, w *faultWorld, state any) (opResult, error) {
				s := state.(*tailsGrantState)
				st, body, err := httpJSON(ctx, w, http.MethodDelete, fmt.Sprintf("/api/v1/connect/ref-grants/%d", s.grantID), nil)
				if err != nil {
					return opResult{}, err
				}
				return httpResult(st, body), nil
			},
		},
		operation{
			Key: "GRPC keyorix.v1.ConnectService.CreateRefGrant",
			Setup: func(ctx context.Context, w *faultWorld) (any, error) {
				return setupTailsGrant(ctx, w, false)
			},
			Execute: func(ctx context.Context, w *faultWorld, state any) (opResult, error) {
				s := state.(*tailsGrantState)
				_, err := pb.NewConnectServiceClient(w.grpcConn).CreateRefGrant(w.grpcCtx, &pb.CreateConnectRefGrantRequest{
					RoleId: uint32(s.roleID), Connector: tailsConnector, RefPrefix: tailsGrantRef,
				})
				return tailsGRPCResult(err)
			},
		},
		operation{
			Key: "GRPC keyorix.v1.ConnectService.DeleteRefGrant",
			Setup: func(ctx context.Context, w *faultWorld) (any, error) {
				return setupTailsGrant(ctx, w, true)
			},
			Execute: func(ctx context.Context, w *faultWorld, state any) (opResult, error) {
				s := state.(*tailsGrantState)
				_, err := pb.NewConnectServiceClient(w.grpcConn).DeleteRefGrant(w.grpcCtx, &pb.DeleteConnectRefGrantRequest{Id: uint32(s.grantID)})
				return tailsGRPCResult(err)
			},
		},
	)
	registerOverrides("zz_tails_dec2_connect", map[string]overrideEntry{
		"REST POST /api/v1/connect/ref-grants":          {StatusFuzzed, "opCatalog[zz_tails_dec2] — zz_tails_dec2_connect_ops_test.go"},
		"REST DELETE /api/v1/connect/ref-grants/{id}":   {StatusFuzzed, "opCatalog[zz_tails_dec2] — zz_tails_dec2_connect_ops_test.go"},
		"GRPC keyorix.v1.ConnectService.CreateRefGrant": {StatusFuzzed, "opCatalog[zz_tails_dec2] — zz_tails_dec2_connect_ops_test.go"},
		"GRPC keyorix.v1.ConnectService.DeleteRefGrant": {StatusFuzzed, "opCatalog[zz_tails_dec2] — zz_tails_dec2_connect_ops_test.go"},
	})
}
