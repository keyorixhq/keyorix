package interceptors

// ADMISSION-TESTS-1: adversarial tests of the gRPC admission interceptors.

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/keyorixhq/keyorix/internal/config"
)

// TestGRPCAdmission_RetryAfterTrailerIsTheConfiguredValue: the retry-after
// trailer of a refused call is server.admission.retry_after_seconds, and 2 when
// unset, the same value the REST side sends.
func TestGRPCAdmission_RetryAfterTrailerIsTheConfiguredValue(t *testing.T) {
	for _, tc := range []struct {
		set  int
		want string
	}{{0, "2"}, {11, "11"}} {
		cfg := &config.AdmissionConfig{Enabled: true, MaxInFlight: 1, MaxWait: "1ms", RetryAfterSeconds: tc.set}
		holdGRPCSlot(t, cfg)
		tr := &admTransport{}
		ctx := grpc.NewContextWithServerTransportStream(grpcCtxForUser(1, 0), tr)
		_, err := AdmissionInterceptor(cfg)(ctx, nil, listSecrets, func(context.Context, any) (any, error) {
			t.Fatal("a refused call ran its handler")
			return nil, nil
		})
		require.Equal(t, codes.Unavailable, status.Code(err))
		require.Equal(t, []string{tc.want}, tr.trailer.Get("retry-after"))
	}
}
