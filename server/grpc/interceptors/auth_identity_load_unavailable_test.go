package interceptors

// auth_identity_load_unavailable_test.go -- regression coverage for #6003.
//
// After a session token or PAT validates, authenticateRequest loads the caller's
// roles and permissions with core.GetUserIdentity, which passes the storage error
// through. A failed read there is an outage, whatever its shape: the RPC must be
// refused with codes.Unavailable and the fixed storage text (retry), never reach
// the handler, never repeat the driver text, and not spend the peer IP's
// failed-auth budget. Before #6003 every such error answered codes.Internal.
//
// The faults are injected with internal/faultstorage on the exact read over the
// real storage. The error shapes are deliberately NOT connection-shaped (a scan
// error), which core.IsAuthorizeTransient would not recognise: that is the shape
// faultops measured on this site.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"gorm.io/gorm"
)

const grpcIdentityScanFault = "sql: Scan error on column index 2, name \"name\": converting NULL to string is unsupported"

// identityLoadReads are the two storage reads GetUserIdentity makes, with the call
// number of the one made BY GetUserIdentity: ValidateSessionToken already read the
// user's roles once (#1944), so the identity's roles read is GetUserRoles#2, while
// GetUserPermissions is read only by GetUserIdentity.
var identityLoadReads = []struct {
	method string
	nth    int
}{
	{"GetUserPermissions", 1},
	{"GetUserRoles", 2},
}

func TestAuthInterceptor_IdentityLoadStorageFault_IsUnavailable(t *testing.T) {
	for _, read := range identityLoadReads {
		t.Run(read.method, func(t *testing.T) {
			h := setupAuthHelper(t)
			defer h.Cleanup()
			mintSessionForTest(t, h, 6003, "grpc-6003", "grpc-6003-token", time.Now().Add(time.Hour))

			fs := faultstorage.NewFaultyStorage(h.Storage, nil)
			interceptor := AuthInterceptor(core.NewKeyorixCore(fs), false)
			const ip = "198.51.100.63"
			reached := 0
			call := func() error {
				_, err := interceptor(bearerCtxFromIP("grpc-6003-token", ip), nil,
					&grpc.UnaryServerInfo{FullMethod: secretMethod},
					func(context.Context, any) (any, error) { reached++; return "ok", nil })
				return err
			}

			require.NoError(t, call(), "healthy storage: the session authenticates")
			require.Equal(t, 1, reached)

			fs.Arm(&faultstorage.FaultSpec{Method: read.method, NthCall: read.nth, Kind: faultstorage.KindError, Err: errors.New(grpcIdentityScanFault)})
			err := call()
			require.True(t, fs.Fired(), "precondition: the fault must fire on %s#%d", read.method, read.nth)
			require.Equal(t, codes.Unavailable, status.Code(err),
				"a storage fault loading the caller's identity is an outage (retry), not Internal: %v", err)
			require.Equal(t, core.StorageReadUnavailableMessage, status.Convert(err).Message(),
				"the identity-load refusal carries the fixed storage text, not the credential-lookup text")
			require.NotContains(t, status.Convert(err).Message(), "Scan error", "the storage error's text must never reach the client")
			require.Equal(t, 1, reached, "the refused RPC must never reach the handler")

			for i := range grpcTokenAuthFailureBurst {
				require.True(t, recordGRPCTokenAuthFailure(ip),
					"budget slot %d must still be available: an identity-load outage is not a bad-credential attempt", i)
			}
		})
	}
}

// TestStreamAuthInterceptor_IdentityLoadStorageFault_IsUnavailable: the stream
// interceptor shares authenticateRequest, so the same fault gets the same answer.
func TestStreamAuthInterceptor_IdentityLoadStorageFault_IsUnavailable(t *testing.T) {
	h := setupAuthHelper(t)
	defer h.Cleanup()
	mintSessionForTest(t, h, 6004, "grpc-6003-stream", "grpc-6003-stream-token", time.Now().Add(time.Hour))

	fs := faultstorage.NewFaultyStorage(h.Storage, nil)
	interceptor := StreamAuthInterceptor(core.NewKeyorixCore(fs), false)
	fs.Arm(&faultstorage.FaultSpec{Method: "GetUserPermissions", NthCall: 1, Kind: faultstorage.KindError, Err: errors.New(grpcIdentityScanFault)})
	reached := false
	err := interceptor(nil, &fakeStream{ctx: streamBearerCtx("grpc-6003-stream-token")},
		&grpc.StreamServerInfo{FullMethod: secretMethod},
		func(any, grpc.ServerStream) error { reached = true; return nil })
	require.True(t, fs.Fired(), "precondition: the fault must fire on GetUserPermissions#1")
	require.Equal(t, codes.Unavailable, status.Code(err), "stream: an identity-load storage fault is Unavailable: %v", err)
	require.Equal(t, core.StorageReadUnavailableMessage, status.Convert(err).Message())
	require.False(t, reached, "the refused stream must never reach the handler")
}

// TestAuthInterceptor_IdentityLoadPositiveNotFound_StaysInternal pins the other
// side of the classification: a positive not-found from the identity read is not
// an outage (retrying would not help), so it keeps codes.Internal, and the
// request is still refused.
func TestAuthInterceptor_IdentityLoadPositiveNotFound_StaysInternal(t *testing.T) {
	h := setupAuthHelper(t)
	defer h.Cleanup()
	mintSessionForTest(t, h, 6005, "grpc-6003-nf", "grpc-6003-nf-token", time.Now().Add(time.Hour))

	fs := faultstorage.NewFaultyStorage(h.Storage, nil)
	interceptor := AuthInterceptor(core.NewKeyorixCore(fs), false)
	fs.Arm(&faultstorage.FaultSpec{Method: "GetUserPermissions", NthCall: 1, Kind: faultstorage.KindError, Err: gorm.ErrRecordNotFound})
	reached := false
	_, err := interceptor(bearerCtx("grpc-6003-nf-token"), nil,
		&grpc.UnaryServerInfo{FullMethod: secretMethod},
		func(context.Context, any) (any, error) { reached = true; return "ok", nil })
	require.True(t, fs.Fired(), "precondition: the fault must fire on GetUserPermissions#1")
	require.Equal(t, codes.Internal, status.Code(err), "a positive not-found is not an outage: %v", err)
	require.False(t, reached, "the refused RPC must never reach the handler")
}
