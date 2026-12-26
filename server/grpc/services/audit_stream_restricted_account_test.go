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

// cancelOnSendStream cancels the client context from inside Send and then waits past
// the re-authorization interval, so when StreamAuditLogs returns to its select loop the
// client cancel and the re-authorization tick are both ready (#5848).
type cancelOnSendStream struct {
	*fakeAuditStream
	cancel context.CancelFunc
	wait   time.Duration
}

func (s *cancelOnSendStream) Send(m *pb.AuditLog) error {
	s.cancel()
	time.Sleep(s.wait)
	return s.fakeAuditStream.Send(m)
}

// #5848: a client that cancels while the re-authorization tick is also due must end the
// stream as a cancel. The tick reads the account on the cancelled context; that read
// fails, and the failure used to be answered as a PermissionDenied refusal (or as
// Unavailable when the permission read failed first). Go's select
// picks between the two ready cases at random, so one run proves nothing: each round
// makes both ready and the rounds repeat until a pre-fix tree fails with certainty.
func TestAuditService_StreamAuditLogs_ClientCancelWithDueReauthIsNotARefusal_5848(t *testing.T) {
	oldFallback := auditStreamFallbackInterval
	oldReauth := auditStreamReauthInterval
	auditStreamFallbackInterval = time.Hour // only the re-auth tick and the cancel are ready
	auditStreamReauthInterval = 5 * time.Millisecond
	defer func() { auditStreamFallbackInterval = oldFallback; auditStreamReauthInterval = oldReauth }()

	for round := range 40 {
		svc, db := newStreamCore(t)
		uid := uint(1)
		seen := &models.AuditEvent{EventType: "role.removed", UserID: &uid, EventTime: time.Now()}
		require.NoError(t, db.Create(seen).Error)
		require.NoError(t, db.Create(&models.AuditEvent{EventType: "role.assigned", UserID: &uid, EventTime: time.Now()}).Error)

		ctx, cancel := context.WithCancel(authCtx(1, "admin", "audit.read"))
		stream := &cancelOnSendStream{fakeAuditStream: &fakeAuditStream{ctx: ctx}, cancel: cancel, wait: 30 * time.Millisecond}
		after := uint32(seen.ID) // the second event is the replayed backlog
		err := svc.StreamAuditLogs(&pb.StreamAuditLogsRequest{AfterId: &after}, stream)
		cancel()
		require.Error(t, err, "round %d", round)
		require.NotEqual(t, codes.PermissionDenied, status.Code(err), "round %d: a client cancel was answered as a refusal: %v", round, err)
		require.ErrorIs(t, err, context.Canceled, "round %d", round)
	}
}

// The other half of #5848: with a live client context a storage fault on the tick is
// still a refusal that ends the stream (fail closed), not a silent keep-alive.
func TestAuditService_StreamAuditLogs_StorageFaultOnReauthWithLiveContextEndsClosed_5848(t *testing.T) {
	oldFallback := auditStreamFallbackInterval
	oldReauth := auditStreamReauthInterval
	auditStreamFallbackInterval = time.Hour
	auditStreamReauthInterval = 15 * time.Millisecond
	defer func() { auditStreamFallbackInterval = oldFallback; auditStreamReauthInterval = oldReauth }()

	svc, db := newStreamCore(t)
	ctx, cancel := context.WithCancel(authCtx(1, "admin", "audit.read"))
	defer cancel()
	stream := &fakeAuditStream{ctx: ctx}
	done := make(chan error, 1)
	go func() { done <- svc.StreamAuditLogs(&pb.StreamAuditLogsRequest{}, stream) }()
	waitForStreamSlot(t, svc, fmt.Sprintf("%s:%d", core.ActorTypeUser, 1))

	require.NoError(t, db.Migrator().DropTable(&models.User{}))

	select {
	case err := <-done:
		require.Error(t, err)
		assert.NoError(t, ctx.Err(), "the client context is still live")
		assert.Equal(t, codes.PermissionDenied, status.Code(err), "a storage fault on a live stream must end it closed")
	case <-time.After(5 * time.Second):
		t.Fatal("the stream stayed open after the account read started failing")
	}
}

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
				err := <-done
				assert.NotEqual(t, codes.PermissionDenied, status.Code(err), "the active stream ended on the client's cancel, not a refusal")
				assert.ErrorIs(t, err, context.Canceled)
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
