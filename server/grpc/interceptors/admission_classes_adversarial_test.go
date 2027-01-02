package interceptors

// ADMISSION-TESTS-1 item 1: every gRPC class-table row gets its class under saturation.

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/keyorixhq/keyorix/internal/admission"
	"github.com/keyorixhq/keyorix/internal/config"
)

// TestGRPCAdmission_EveryTableRowGetsItsClass: with the slot held and the queue
// full, every exempt row of the gRPC class table is served, on unary calls and on
// stream opens, and every other row, an unknown method and a case variant of an
// exempt method are refused: an unclassified method follows the Normal default
// and is never silently exempt.
func TestGRPCAdmission_EveryTableRowGetsItsClass(t *testing.T) {
	cfg := &config.AdmissionConfig{Enabled: true, MaxInFlight: 1, MaxWaiting: 1, MaxWait: "1ms"}
	holdGRPCSlot(t, cfg)
	unary := AdmissionInterceptor(cfg)
	stream := StreamAdmissionInterceptor(cfg)
	ok := func(context.Context, any) (any, error) { return "ok", nil }
	okStream := func(any, grpc.ServerStream) error { return nil }

	methods := map[string]bool{ // full method -> exempt
		"/keyorix.v1.SecretService/ListSecrets":             false,
		"/keyorix.v1.NoSuchService/RevokeEverything":        false,
		"/keyorix.v1.breakglassservice/activatebreakglass":  false,
		"/keyorix.v1.BreakGlassService/ActivateBreakGlass/": false,
		"keyorix.v1.BreakGlassService/ActivateBreakGlass":   false,
		"": false,
	}
	nExempt := 0
	for m, e := range admission.GRPCTable() {
		methods[m] = e.Class.Exempt()
		if e.Class.Exempt() {
			nExempt++
		}
	}
	require.GreaterOrEqual(t, nExempt, 12, "the table lost exempt rows")
	for m, exempt := range methods {
		_, err := unary(grpcCtxForUser(1, 0), nil, &grpc.UnaryServerInfo{FullMethod: m}, ok)
		ss := &admSendStream{fakeServerStream: fakeServerStream{ctx: grpcCtxForUser(1, 0)}}
		serr := stream(nil, ss, &grpc.StreamServerInfo{FullMethod: m}, okStream)
		if exempt {
			require.NoError(t, err, "unary %s must never be refused", m)
			require.NoError(t, serr, "stream open %s must never be refused", m)
		} else {
			require.Equal(t, codes.Unavailable, status.Code(err), "unary %s must follow the Normal default", m)
			require.Equal(t, codes.Unavailable, status.Code(serr), "stream open %s must follow the Normal default", m)
		}
	}
}
