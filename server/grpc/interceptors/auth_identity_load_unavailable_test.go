package interceptors

// auth_identity_load_unavailable_test.go — #6003. After the credential is
// validated, the user branch loads the caller's roles and permissions
// (GetUserIdentity). A storage fault there is retryable: codes.Unavailable with
// fixed text that repeats nothing of the cause, never Internal ("server bug"),
// and the handler is never reached. A positive not-found is not a storage fault
// and keeps Internal.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestIdentityLoadRefusal_StorageFaultIsUnavailable(t *testing.T) {
	const cause = "sql: Scan error on column index 2, name \"name\": secret-dsn-host:5432"
	for _, tc := range []struct {
		name string
		err  error
		want codes.Code
	}{
		{"scan error", errors.New(cause), codes.Unavailable},
		{"wrapped scan error", fmt.Errorf("retrieval failed: %w", errors.New(cause)), codes.Unavailable},
		{"context canceled", context.Canceled, codes.Unavailable},
		{"positive not-found", storage.ErrUserNotFound, codes.Internal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := identityLoadRefusal(tc.err)
			require.Error(t, err)
			assert.Equal(t, tc.want, status.Code(err))
			msg := status.Convert(err).Message()
			assert.False(t, strings.Contains(msg, "secret-dsn-host") || strings.Contains(msg, "Scan error"),
				"the status text must not repeat the storage cause: %q", msg)
			if tc.want == codes.Unavailable {
				assert.Equal(t, identityLoadUnavailableMessage, msg)
			}
		})
	}
}
