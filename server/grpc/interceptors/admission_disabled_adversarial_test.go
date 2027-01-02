package interceptors

// ADMISSION-TESTS-1 item 4: server.admission.enabled false is a true no-op on gRPC.

import (
	"context"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	"github.com/keyorixhq/keyorix/internal/config"
)

// TestGRPCAdmission_DisabledIsANoOp: a disabled interceptor calls the handler
// with the caller's own context and request and allocates nothing per call.
func TestGRPCAdmission_DisabledIsANoOp(t *testing.T) {
	cfg := &config.AdmissionConfig{MaxInFlight: 1}
	unary := AdmissionInterceptor(cfg)
	stream := StreamAdmissionInterceptor(cfg)
	ctx := grpcCtxForUser(1, 0)
	handler := func(c context.Context, req any) (any, error) { return req, nil }
	info := &grpc.UnaryServerInfo{FullMethod: "/keyorix.v1.SecretService/ListSecrets"}
	sinfo := &grpc.StreamServerInfo{FullMethod: "/keyorix.v1.AuditService/StreamAuditLogs"}
	ss := &admSendStream{fakeServerStream: fakeServerStream{ctx: ctx}}
	var seen grpc.ServerStream
	sh := func(_ any, s grpc.ServerStream) error { seen = s; return nil }
	require.NoError(t, stream(nil, ss, sinfo, sh))
	require.Same(t, ss, seen, "a disabled stream interceptor must not wrap the stream")

	g := runtime.NumGoroutine()
	allocs := testing.AllocsPerRun(1000, func() {
		if _, err := unary(ctx, nil, info, handler); err != nil {
			panic(err)
		}
		if err := stream(nil, ss, sinfo, sh); err != nil {
			panic(err)
		}
	})
	require.Zero(t, allocs, "a disabled admission interceptor must not allocate per call")
	require.LessOrEqual(t, runtime.NumGoroutine(), g)
}
