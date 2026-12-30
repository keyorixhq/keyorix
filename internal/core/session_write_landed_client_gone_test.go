package core

// session_write_landed_client_gone_test.go — UNDELIVERED-TAILS-1 item 1. A
// session write reports an error although its row landed, and the client is
// already gone (the request context is cancelled). sessionWriteLanded's
// read-back used to run on that context: it failed at once, the row was
// audited as unresolved and left live, a session nobody received. It now reads
// back on undoContext and deletes a landed row it can no longer deliver. The
// assertions are on the session table, not on the returned error: the error
// was the same before the fix. File-backed SQLite and Postgres
// (forCompensationBackends, KEYORIX_TEST_PG_DSN).

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

var errInjectedLostAck = errors.New("injected: the write committed, its acknowledgement was lost")

func liveSessionsOf(t *testing.T, st *store.LocalStorage, userID uint) int64 {
	t.Helper()
	var n int64
	require.NoError(t, st.DB().Model(&models.Session{}).Where("user_id = ?", userID).Count(&n).Error)
	return n
}

// The login insert (createSession) on a request whose client left before the
// call: the insert commits (on a detached context, as a driver that had already
// sent it would) and reports an error.
func TestSessionWriteLanded_ClientGoneLoginInsertLandedIsRevoked(t *testing.T) {
	forCompensationBackends(t, func(t *testing.T, c *KeyorixCore, st *store.LocalStorage) {
		before := liveSessionsOf(t, st, 1)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		committed := false
		c.storage = hooked(st, &storeHooks{
			CreateSession: func(next storage.Storage, ctx context.Context, s *models.Session) (*models.Session, error) {
				got, err := next.CreateSession(context.WithoutCancel(ctx), s)
				require.NoError(t, err)
				committed = got != nil
				return nil, errInjectedLostAck
			},
		})
		session, err := c.mintLoginSession(ctx, 1, "ua", "1.2.3.4", false)
		c.storage = st

		require.True(t, committed, "calibration: the row must have landed")
		require.Error(t, err)
		assert.Nil(t, session)
		assert.Equal(t, before, liveSessionsOf(t, st, 1), "a landed session the gone client can never receive is deleted")
		assert.EqualValues(t, 1, auditCount(t, st.DB(), EventUndeliveredSessionRevoked))
		assert.Zero(t, auditCount(t, st.DB(), EventUndeliveredSessionUnresolved))
	})
}

// The refresh rotation: it commits (retiring the old row, writing the new one),
// the client leaves, and the rotation reports an error. The new session is
// deleted rather than left live with nobody holding its token.
func TestSessionWriteLanded_ClientGoneRefreshRotationLandedIsRevoked(t *testing.T) {
	forCompensationBackends(t, func(t *testing.T, c *KeyorixCore, st *store.LocalStorage) {
		old, err := c.mintLoginSession(context.Background(), 1, "ua", "1.2.3.4", false)
		require.NoError(t, err)
		before := liveSessionsOf(t, st, 1)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var newToken string
		c.storage = hooked(st, &storeHooks{
			RotateSession: func(next storage.Storage, ctx context.Context, oldID uint, s *models.Session, now time.Time) (*models.Session, bool, error) {
				_, won, err := next.RotateSession(ctx, oldID, s, now)
				require.NoError(t, err)
				require.True(t, won)
				newToken = s.SessionToken
				cancel()
				return nil, false, errInjectedLostAck
			},
		})
		fresh, err := c.RefreshSession(ctx, old.SessionToken)
		c.storage = st

		require.NotEmpty(t, newToken, "calibration: the rotation must have committed")
		require.Error(t, err)
		assert.Nil(t, fresh)
		_, gerr := st.GetSession(context.Background(), newToken)
		assert.True(t, storage.IsSessionNotFound(gerr), "the rotated session the gone client can never receive is deleted: %v", gerr)
		assert.Equal(t, before, liveSessionsOf(t, st, 1), "only the old (retired) row remains; the new one is gone")
		assert.EqualValues(t, 1, auditCount(t, st.DB(), EventUndeliveredSessionRevoked))
		assert.Zero(t, auditCount(t, st.DB(), EventUndeliveredSessionUnresolved))
	})
}

// The setup-token consume transaction (setupConsumeLanded) committed with its
// session and reported an error after the client left: not delivered, deleted.
func TestSessionWriteLanded_ClientGoneSetupConsumeLandedIsRevoked(t *testing.T) {
	forCompensationBackends(t, func(t *testing.T, c *KeyorixCore, st *store.LocalStorage) {
		before := liveSessionsOf(t, st, 1)
		row, err := c.newSessionRow(1, "ua", "1.2.3.4", false)
		require.NoError(t, err)
		token := row.SessionToken
		_, err = st.CreateSession(context.Background(), row)
		require.NoError(t, err)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		session := &models.Session{UserID: 1, SessionToken: token}
		landing, delivered := c.setupConsumeLanded(ctx, 1, "1.2.3.4", session, nil, errInjectedLostAck)

		assert.False(t, delivered, "a session the gone client can never receive is not delivered")
		assert.Equal(t, writeLanded, landing, "but its transaction did commit (setup_consume_landing_test.go)")
		assert.Equal(t, before, liveSessionsOf(t, st, 1), "and it is deleted")
		assert.EqualValues(t, 1, auditCount(t, st.DB(), EventUndeliveredSessionRevoked))
		assert.Zero(t, auditCount(t, st.DB(), EventUndeliveredSessionUnresolved))
	})
}

// Calibration: with the client still there the landed row is delivered as
// before (TestMintLoginSession_WriteCommittedDespiteError_DeliversThatSession
// covers the login path); the client-gone branch must not take that case.
func TestSessionWriteLanded_ClientPresentLandedIsDelivered(t *testing.T) {
	forCompensationBackends(t, func(t *testing.T, c *KeyorixCore, st *store.LocalStorage) {
		row, err := c.newSessionRow(1, "ua", "1.2.3.4", false)
		require.NoError(t, err)
		token := row.SessionToken
		_, err = st.CreateSession(context.Background(), row)
		require.NoError(t, err)

		got := c.sessionWriteLanded(context.Background(), token, 1, "1.2.3.4", "login", errInjectedLostAck)

		require.NotNil(t, got)
		_, gerr := st.GetSession(context.Background(), token)
		assert.NoError(t, gerr, "the delivered session stays live")
		assert.Zero(t, auditCount(t, st.DB(), EventUndeliveredSessionRevoked))
	})
}
