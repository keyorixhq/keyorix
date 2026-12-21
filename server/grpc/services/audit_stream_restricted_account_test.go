package services

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	pb "github.com/keyorixhq/keyorix/server/proto/pb"
)

// #5819: per-call gRPC auth refuses a principal in a restricted account state
// (core.AccountRestricted: pending_first_login, password_reset_required), so
// the audit stream's re-authorization tick must too. A principal moved into a
// restricted state after the stream opened used to keep it, because the tick
// checked only core.AccountLoginBlocked, which is false for those states. The
// stream now ends with PermissionDenied on the next tick, like a suspension
// (TestAuditService_StreamAuditLogs_SuspendedAccountTerminatesStream). The
// active control shows the tick does not end a healthy stream.
func TestAuditService_StreamAuditLogs_RestrictedAccountTerminatesStream_5819(t *testing.T) {
	old := auditStreamFallbackInterval
	oldReauth := auditStreamReauthInterval
	auditStreamFallbackInterval = 15 * time.Millisecond
	auditStreamReauthInterval = 15 * time.Millisecond
	defer func() { auditStreamFallbackInterval = old; auditStreamReauthInterval = oldReauth }()

	for _, tc := range []struct {
		state string
		ends  bool
	}{
		{core.AccountPasswordResetRequired, true},
		{core.AccountPendingFirstLogin, true},
		{core.AccountActive, false},
	} {
		t.Run(tc.state, func(t *testing.T) {
			svc, db := newStreamCore(t)
			ctx, cancel := context.WithCancel(authCtx(1, "admin", "audit.read"))
			defer cancel()
			stream := &fakeAuditStream{ctx: ctx}

			done := make(chan error, 1)
			go func() { done <- svc.StreamAuditLogs(&pb.StreamAuditLogsRequest{}, stream) }()
			waitForStreamSlot(t, svc, fmt.Sprintf("%s:%d", core.ActorTypeUser, 1))

			require.NoError(t, db.Model(&models.User{}).Where("id = ?", 1).
				Update("account_state", tc.state).Error)

			if !tc.ends {
				select {
				case err := <-done:
					t.Fatalf("an active account's stream ended: %v", err)
				case <-time.After(200 * time.Millisecond): // ~13 reauth ticks
				}
				cancel()
				assert.NotEqual(t, codes.PermissionDenied, status.Code(<-done), "the active stream ended on the client's cancel, not a refusal")
				return
			}
			select {
			case err := <-done:
				assert.Equal(t, codes.PermissionDenied, status.Code(err),
					"the stream must end once the account is in state %q", tc.state)
			case <-time.After(time.Second):
				t.Fatalf("stream did not terminate after the account moved to %q", tc.state)
			}
		})
	}
}
