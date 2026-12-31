package interceptors

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/keyorixhq/keyorix/internal/admission"
	"github.com/keyorixhq/keyorix/internal/config"
)

// admTransport records the trailer a refusal sets.
type admTransport struct{ trailer metadata.MD }

func (*admTransport) Method() string               { return "" }
func (*admTransport) SetHeader(metadata.MD) error  { return nil }
func (*admTransport) SendHeader(metadata.MD) error { return nil }
func (s *admTransport) SetTrailer(md metadata.MD) error {
	s.trailer = metadata.Join(s.trailer, md)
	return nil
}

func admGRPCCfg() *config.AdmissionConfig {
	return &config.AdmissionConfig{Enabled: true, MaxInFlight: 1, MaxWait: "20ms"}
}

func holdGRPCSlot(t *testing.T, cfg *config.AdmissionConfig) {
	t.Helper()
	release, r := admission.For(cfg).Admit(context.Background(), admission.HTTP, admission.Normal)
	require.Equal(t, admission.Admitted, r)
	t.Cleanup(release)
}

var listSecrets = &grpc.UnaryServerInfo{FullMethod: "/keyorix.v1.SecretService/ListSecrets"}

// TestGRPCAdmission_UnavailableWithRetryAfter: with the slot held (here by the
// REST side: one limit for both), a call is answered Unavailable with the busy
// message and a retry-after trailer, and its handler does not run.
func TestGRPCAdmission_UnavailableWithRetryAfter(t *testing.T) {
	cfg := admGRPCCfg()
	icpt := AdmissionInterceptor(cfg)
	ran := 0
	handler := func(context.Context, any) (any, error) { ran++; return "ok", nil }

	_, err := icpt(grpcCtxForUser(1, 0), nil, listSecrets, handler)
	require.NoError(t, err, "a free slot admits")
	require.Equal(t, 1, ran)

	holdGRPCSlot(t, cfg)
	tr := &admTransport{}
	ctx := grpc.NewContextWithServerTransportStream(grpcCtxForUser(1, 0), tr)
	_, err = icpt(ctx, nil, listSecrets, handler)
	require.Equal(t, codes.Unavailable, status.Code(err))
	require.Equal(t, "The service is temporarily busy. Please retry shortly.", status.Convert(err).Message())
	require.Equal(t, []string{"2"}, tr.trailer.Get("retry-after"))
	require.Equal(t, 1, ran, "a refused call runs no handler")
}

// Narrowing and emergency RPCs are served with the slot held; a call with no
// principal never asks the limiter.
func TestGRPCAdmission_NarrowingEmergencyAndUnauthenticatedNotRefused(t *testing.T) {
	cfg := admGRPCCfg()
	icpt := AdmissionInterceptor(cfg)
	holdGRPCSlot(t, cfg)
	ok := func(context.Context, any) (any, error) { return "ok", nil }
	for _, m := range []string{
		"/keyorix.v1.ShareService/RevokeShare",
		"/keyorix.v1.MachineIdentityService/RevokeMachineToken",
		"/keyorix.v1.SecretService/RevokeSecretACL",
		"/keyorix.v1.DynamicSecretService/RevokeLease",
		"/keyorix.v1.GroupService/RemoveGroupMember",
		"/keyorix.v1.RoleService/RemoveRole",
		"/keyorix.v1.BreakGlassService/ActivateBreakGlass",
		"/keyorix.v1.BreakGlassService/RevokeBreakGlass",
	} {
		_, err := icpt(grpcCtxForUser(1, 0), nil, &grpc.UnaryServerInfo{FullMethod: m}, ok)
		require.NoError(t, err, m)
	}
	for range 20 {
		_, err := icpt(context.Background(), nil, listSecrets, ok)
		require.NoError(t, err, "no principal: no slot asked")
	}
}

// TestGRPCAdmission_StreamDoesNotHoldASlot: a stream takes the slot at open and
// gives it back at its first message, while the stream keeps running; a stream
// that never sends gives it back after streamOpenHold. A stream refused at open
// gets Unavailable.
func TestGRPCAdmission_StreamDoesNotHoldASlot(t *testing.T) {
	cfg := admGRPCCfg()
	stream := StreamAdmissionInterceptor(cfg)
	unary := AdmissionInterceptor(cfg)
	info := &grpc.StreamServerInfo{FullMethod: "/keyorix.v1.AuditService/StreamAuditLogs", IsServerStream: true}
	ok := func(context.Context, any) (any, error) { return "ok", nil }

	sent, finish := make(chan struct{}), make(chan struct{})
	stop := sync.OnceFunc(func() { close(finish) })
	t.Cleanup(stop) // a failed assertion below must not leave a stream blocked
	ss := &admSendStream{fakeServerStream: fakeServerStream{ctx: grpcCtxForUser(1, 0)}}
	done := make(chan error, 1)
	go func() {
		done <- stream(nil, ss, info, func(_ any, s grpc.ServerStream) error {
			_, err := unary(grpcCtxForUser(2, 0), nil, listSecrets, ok)
			assert.Equal(t, codes.Unavailable, status.Code(err), "the opening stream holds the slot")
			assert.NoError(t, s.SendMsg("first"))
			close(sent)
			<-finish // the stream keeps running
			return nil
		})
	}()
	select {
	case <-sent:
	case err := <-done:
		t.Fatalf("the first stream was refused at open: %v", err)
	}
	_, err := unary(grpcCtxForUser(2, 0), nil, listSecrets, ok)
	require.NoError(t, err, "a running stream holds no slot")

	// A second stream that never sends: it opens on the free slot and gives it
	// back after streamOpenHold even though it sends nothing.
	quiet, opened := make(chan error, 1), make(chan struct{})
	go func() {
		quiet <- stream(nil, &admSendStream{fakeServerStream: fakeServerStream{ctx: grpcCtxForUser(3, 0)}}, info,
			func(_ any, _ grpc.ServerStream) error { close(opened); <-finish; return nil })
	}()
	select {
	case <-opened:
	case err := <-quiet:
		t.Fatalf("the silent stream was refused at open: %v", err)
	}
	_, err = unary(grpcCtxForUser(2, 0), nil, listSecrets, ok)
	require.Equal(t, codes.Unavailable, status.Code(err), "the silent stream holds the slot while it opens")
	require.Eventually(t, func() bool {
		_, err := unary(grpcCtxForUser(2, 0), nil, listSecrets, ok)
		return err == nil
	}, streamOpenHold+2*time.Second, 50*time.Millisecond, "a silent stream gives its slot back after streamOpenHold")

	holdGRPCSlot(t, cfg)
	err = stream(nil, &admSendStream{fakeServerStream: fakeServerStream{ctx: grpcCtxForUser(4, 0)}}, info,
		func(any, grpc.ServerStream) error { t.Error("refused stream ran its handler"); return nil })
	require.Equal(t, codes.Unavailable, status.Code(err), "a stream over the limit is refused at open")

	stop()
	require.NoError(t, <-done)
	require.NoError(t, <-quiet)
}

type admSendStream struct{ fakeServerStream }

func (*admSendStream) SendMsg(any) error { return nil }
func (*admSendStream) RecvMsg(any) error { return nil }
