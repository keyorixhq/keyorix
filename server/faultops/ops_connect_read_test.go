package faultops

import (
	"context"
	"fmt"
	"net/http"

	"github.com/keyorixhq/keyorix/internal/connect"
	"github.com/keyorixhq/keyorix/internal/core"
)

// The Connect read-through (ADR-043): REST POST /api/v1/connect/{name}/secret:read
// (LOGIN-OUTAGE-SALVAGE-1 item 4).
//
// The route writes no table of its own; its one durable effect is the
// connect.secret_read success row, and that row is part of the disclosure: a value
// whose row was not recorded is never returned (core.ReadFederatedSecret, as a
// native read's value is not). connect_read_audit_before_disclosure_test.go drives
// the audit append's fault directly; this op puts the route in the sweep so every
// storage call on its path is faulted too.
//
// The world has no connector, so Setup wires one into this iteration's core (it is
// rebuilt on every reset, see newWorldCore): a static in-process connector, scope
// platform, read by the bootstrapped admin. Nothing is dialed.
const (
	connectFuzzConnector = "fuzz-fed"
	connectFuzzRef       = "app/db"
	connectFuzzValue     = "fuzz-federated-upstream-value"
)

// staticConnector answers every ref with one fixed value.
type staticConnector struct{ name, val string }

func (s staticConnector) Name() string { return s.name }
func (s staticConnector) Type() string { return "fuzz-static" }
func (s staticConnector) GetSecret(context.Context, string) (string, error) {
	return s.val, nil
}

func wireConnectFuzzConnector(w *faultWorld) {
	w.core.SetConnectManager(connect.NewManager([]connect.Connector{staticConnector{name: connectFuzzConnector, val: connectFuzzValue}}))
	w.core.SetConnectOwnership(map[string]core.ConnectOwnership{connectFuzzConnector: {Scope: "platform"}})
}

const connectReadKey = "REST POST /api/v1/connect/{name}/secret:read"

func init() {
	registerOps("connect_read",
		operation{
			Key: connectReadKey,
			Setup: func(_ context.Context, w *faultWorld) (any, error) {
				wireConnectFuzzConnector(w)
				return nil, nil
			},
			Execute: func(ctx context.Context, w *faultWorld, _ any) (opResult, error) {
				st, body, err := httpJSON(ctx, w, http.MethodPost, fmt.Sprintf("/api/v1/connect/%s/secret:read", connectFuzzConnector), map[string]any{
					"ref": connectFuzzRef,
				})
				if err != nil {
					return opResult{}, err
				}
				return httpResult(st, body), nil
			},
		},
	)
	registerOverrides("connect_read", map[string]overrideEntry{
		connectReadKey: {StatusFuzzed, "opCatalog[connect_read] — ops_connect_read_test.go"},
	})
}
