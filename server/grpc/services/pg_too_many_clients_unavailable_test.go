package services

// pg_too_many_clients_unavailable_test.go — PG-STORAGE-UNAVAILABLE-1 item 2 (gRPC).
//
// A Postgres connection refused with SQLSTATE 53300 reaches the services as a
// *storage.PostgresTooManyClientsError. It used to match no classification and every
// error mapper answered codes.Internal; it unwraps to core.ErrStorageReadUnavailable
// now, so each family answers codes.Unavailable with ErrorInfo reason
// storage_unavailable and no driver text.

import (
	"context"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/keyorixhq/keyorix/internal/core"
	kxstorage "github.com/keyorixhq/keyorix/internal/storage"
)

func TestTooManyClients_GRPCMappersAnswerUnavailable(t *testing.T) {
	typed := kxstorage.NewPostgresTooManyClientsError(
		fmt.Errorf("failed to connect to `host=db.internal user=keyorix`: %w",
			&pgconn.PgError{Code: "53300", Message: "sorry, too many clients already"}))
	err := fmt.Errorf("core: reading the thing: %w", typed)
	ctx := context.Background()

	cases := []struct {
		name string
		out  error
	}{
		{"storageUnavailableStatus", func() error { out, _ := storageUnavailableStatus(err); return out }()},
		{"coreErrorStatus (shared adapter)", coreErrorStatus(ctx, err, coreErrorStatusOpts{op: "test"})},
		{"user family", mapUserError(ctx, err)},
		{"share family", mapShareError(ctx, err)},
		{"project family", mapProjectError(ctx, err)},
		{"group family", groupError(ctx, err)},
		{"secret family", mapSecretError(ctx, err)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Error(t, tc.out)
			st := status.Convert(tc.out)
			assert.Equal(t, codes.Unavailable, st.Code(), st.Message())
			assert.Equal(t, core.StorageReadUnavailableMessage, st.Message())
			var info *errdetails.ErrorInfo
			for _, d := range st.Details() {
				if i, ok := d.(*errdetails.ErrorInfo); ok {
					info = i
				}
			}
			require.NotNil(t, info, "machine-readable ErrorInfo")
			assert.Equal(t, storageUnavailableReason, info.Reason)
			for _, leak := range []string{"db.internal", "user=keyorix", "too many clients", "53300"} {
				assert.NotContains(t, st.Message(), leak, "the driver cause must not reach the client")
			}
		})
	}
}
