// access_request_pending_race_test.go — #5781, #5968, #5969.
//
// RequestProjectAccess listed the pending requests and inserted in a separate
// transaction, so concurrent requests from one user for one project each passed the
// read and each inserted (and each notified the admins, which the #G82 guard exists
// to stop). The decision is now repeated inside the write transaction, on the
// requester's row lock, as MFA reset requests do.
//
// Two shapes, on SQLite and on Postgres, over two independent connection pools:
//   - interleaved: replica B's request commits in the window right after replica A's
//     early read, so A's read is stale and only the in-transaction check can refuse;
//   - burst: several requests at once, one succeeds.
//
// RequestSecretAccess had the same pre-fix shape (#5968) and gets the same two
// cases for its (user, secret) pair, plus the count of approver notifications.
// A request whose TTL lapsed while still stored as pending blocked every new
// one until somebody listed the project (#5969); both request shapes now skip it
// and expire it in the transaction that creates its successor.
package core

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func runAccessRequestPendingRace(t *testing.T, f *ctaReview) {
	t.Helper()
	pendingRows := func(userID uint) (pending, created int64) {
		t.Helper()
		require.NoError(t, f.setupDB.Model(&models.AccessRequest{}).
			Where("user_id = ? AND project_id = ? AND secret_id IS NULL AND state = ?", userID, f.projectID, AccessRequestPending).
			Count(&pending).Error)
		require.NoError(t, f.setupDB.Model(&models.AuditEvent{}).
			Where("event_type = ? AND user_id = ? AND project_id = ?", "access_request.created", userID, f.projectID).
			Count(&created).Error)
		return pending, created
	}

	t.Run("a request that read before a concurrent one committed is refused", func(t *testing.T) {
		u := f.user("req5781-interleaved", "")
		var once sync.Once
		fired := false
		require.NoError(t, f.dbA.Callback().Query().After("gorm:query").Register("req5781:after-early-read", func(tx *gorm.DB) {
			if tx.Statement.Table != "access_requests" {
				return
			}
			once.Do(func() {
				fired = true
				_, berr := f.coreB.RequestProjectAccess(f.ctx, f.projectID, u.ID, "", "from B")
				assert.NoError(t, berr, "replica B's request must be accepted")
			})
		}))

		_, err := f.coreA.RequestProjectAccess(f.ctx, f.projectID, u.ID, "", "from A")
		require.True(t, fired, "replica A never read the requests: the interleaving under test never happened")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "you already have a pending access request for this project")
		assert.NotContains(t, err.Error(), "failed to create", "the loser gets the duplicate refusal, not a create failure")

		pending, created := pendingRows(u.ID)
		assert.Equal(t, int64(1), pending, "one pending project-role request per user and project")
		assert.Equal(t, int64(1), created, "the refused request writes no access_request.created row")
	})

	t.Run("a burst of requests leaves one pending request", func(t *testing.T) {
		u := f.user("req5781-burst", "")
		const n = 8
		var wg sync.WaitGroup
		errs := make([]error, n)
		start := make(chan struct{})
		for i := range n {
			wg.Go(func() {
				c := f.coreA
				if i%2 == 1 {
					c = f.coreB
				}
				<-start
				_, errs[i] = c.RequestProjectAccess(f.ctx, f.projectID, u.ID, "", "burst")
			})
		}
		close(start)
		wg.Wait()

		ok := 0
		for _, err := range errs {
			if err == nil {
				ok++
				continue
			}
			assert.EqualError(t, err, "you already have a pending access request for this project", "a loser answers the duplicate refusal, not a storage error")
		}
		assert.Equal(t, 1, ok, "exactly one request succeeds")
		pending, created := pendingRows(u.ID)
		assert.Equal(t, int64(1), pending)
		assert.Equal(t, int64(1), created)
	})

	t.Run("a secret-scoped pending request does not block a project-role request", func(t *testing.T) {
		u := f.user("req5781-secret", "")
		sec := f.secret("req5781-secret-node", f.adminID)
		sid := sec.ID
		require.NoError(t, f.setupDB.Create(&models.AccessRequest{
			ProjectID: f.projectID, UserID: u.ID, SecretID: &sid, State: AccessRequestPending, Reason: "secret",
		}).Error)

		_, err := f.coreA.RequestProjectAccess(f.ctx, f.projectID, u.ID, "", "project role")
		require.NoError(t, err)
		_, err = f.coreB.RequestProjectAccess(f.ctx, f.projectID, u.ID, "", "again")
		require.EqualError(t, err, "you already have a pending access request for this project")
	})
	secretRows := func(userID, secretID uint, name string) (pending, created, notified int64) {
		t.Helper()
		require.NoError(t, f.setupDB.Model(&models.AccessRequest{}).
			Where("user_id = ? AND secret_id = ? AND state = ?", userID, secretID, AccessRequestPending).
			Count(&pending).Error)
		require.NoError(t, f.setupDB.Model(&models.AuditEvent{}).
			Where("event_type = ? AND user_id = ? AND project_id = ?", "access_request.secret_created", userID, f.projectID).
			Count(&created).Error)
		require.NoError(t, f.setupDB.Model(&models.Notification{}).
			Where("type = ? AND message LIKE ?", NotificationAccessRequested, "%\""+name+"\"%").
			Count(&notified).Error)
		return pending, created, notified
	}
	// approvers is how many notifications ONE secret access request sends; a
	// fixture with none would make the notification count prove nothing.
	approvers := func(requesterID uint) int64 {
		t.Helper()
		ids, err := f.setup.projectAdminRecipients(f.ctx, f.projectID)
		require.NoError(t, err)
		n := int64(0)
		for _, id := range ids {
			if id != requesterID {
				n++
			}
		}
		require.Positive(t, n, "the fixture project has no approver to notify")
		return n
	}

	t.Run("a secret request that read before a concurrent one committed is refused", func(t *testing.T) {
		u := f.user("req5968-interleaved", "")
		sec := f.secret("req5968-interleaved-node", f.adminID)
		var once sync.Once
		fired := false
		require.NoError(t, f.dbA.Callback().Query().After("gorm:query").Register("req5968:after-early-read", func(tx *gorm.DB) {
			if tx.Statement.Table != "access_requests" {
				return
			}
			once.Do(func() {
				fired = true
				_, berr := f.coreB.RequestSecretAccess(f.ctx, sec.ID, u.ID, "from B")
				assert.NoError(t, berr, "replica B's request must be accepted")
			})
		}))
		t.Cleanup(func() { _ = f.dbA.Callback().Query().Remove("req5968:after-early-read") })

		_, err := f.coreA.RequestSecretAccess(f.ctx, sec.ID, u.ID, "from A")
		require.True(t, fired, "replica A never read the requests: the interleaving under test never happened")
		require.EqualError(t, err, "you already have a pending access request for this secret", "the loser gets the duplicate refusal, not a create failure")

		pending, created, notified := secretRows(u.ID, sec.ID, sec.Name)
		assert.Equal(t, int64(1), pending, "one pending request per user and secret")
		assert.Equal(t, int64(1), created, "the refused request writes no access_request.secret_created row")
		assert.Equal(t, approvers(u.ID), notified, "one request's notifications, not two")
	})

	t.Run("a burst of secret requests leaves one pending request and one notification", func(t *testing.T) {
		u := f.user("req5968-burst", "")
		sec := f.secret("req5968-burst-node", f.adminID)
		const n = 8
		var wg sync.WaitGroup
		errs := make([]error, n)
		start := make(chan struct{})
		for i := range n {
			wg.Go(func() {
				c := f.coreA
				if i%2 == 1 {
					c = f.coreB
				}
				<-start
				_, errs[i] = c.RequestSecretAccess(f.ctx, sec.ID, u.ID, "burst")
			})
		}
		close(start)
		wg.Wait()

		ok := 0
		for _, err := range errs {
			if err == nil {
				ok++
				continue
			}
			assert.EqualError(t, err, "you already have a pending access request for this secret", "a loser answers the duplicate refusal, not a storage error")
		}
		assert.Equal(t, 1, ok, "exactly one request succeeds")
		pending, created, notified := secretRows(u.ID, sec.ID, sec.Name)
		assert.Equal(t, int64(1), pending)
		assert.Equal(t, int64(1), created)
		assert.Equal(t, approvers(u.ID), notified, "the approvers are notified once, for the one request")
	})

	// #5969: a lapsed request stored as pending (nobody listed the project since its
	// TTL passed) must not refuse a new one, early or in the transaction, and is
	// recorded expired by the request that replaces it.
	lapsed := func(t *testing.T, u *models.User, secretID *uint) *models.AccessRequest {
		t.Helper()
		past := time.Now().UTC().Add(-time.Hour)
		old := &models.AccessRequest{
			ProjectID: f.projectID, UserID: u.ID, SecretID: secretID, State: AccessRequestPending,
			Reason: "lapsed", ExpiresAt: &past, CreatedAt: past.Add(-accessRequestTTL),
		}
		require.NoError(t, f.setupDB.Create(old).Error)
		return old
	}
	stateOf := func(id uint) string {
		var r models.AccessRequest
		require.NoError(t, f.setupDB.First(&r, id).Error)
		return r.State
	}

	t.Run("a lapsed pending project request does not block a new one", func(t *testing.T) {
		u := f.user("req5969-project", "")
		old := lapsed(t, u, nil)
		_, err := f.coreA.RequestProjectAccess(f.ctx, f.projectID, u.ID, "", "after the lapse")
		require.NoError(t, err, "a request whose TTL passed must not answer 'already pending'")
		assert.Equal(t, AccessRequestExpired, stateOf(old.ID), "the lapsed request is recorded expired, not left pending beside its successor")
		pending, created := pendingRows(u.ID)
		assert.Equal(t, int64(1), pending)
		assert.Equal(t, int64(1), created, "only the new request writes a creation row")
		_, err = f.coreB.RequestProjectAccess(f.ctx, f.projectID, u.ID, "", "again")
		require.EqualError(t, err, "you already have a pending access request for this project", "the new, live request still blocks")
	})

	t.Run("a lapsed pending secret request does not block a new one", func(t *testing.T) {
		u := f.user("req5969-secret", "")
		sec := f.secret("req5969-secret-node", f.adminID)
		sid := sec.ID
		old := lapsed(t, u, &sid)
		_, err := f.coreA.RequestSecretAccess(f.ctx, sec.ID, u.ID, "after the lapse")
		require.NoError(t, err, "a request whose TTL passed must not answer 'already pending'")
		assert.Equal(t, AccessRequestExpired, stateOf(old.ID), "the lapsed request is recorded expired, not left pending beside its successor")
		pending, created, _ := secretRows(u.ID, sec.ID, sec.Name)
		assert.Equal(t, int64(1), pending)
		assert.Equal(t, int64(1), created, "only the new request writes a creation row")
		_, err = f.coreB.RequestSecretAccess(f.ctx, sec.ID, u.ID, "again")
		require.EqualError(t, err, "you already have a pending access request for this secret", "the new, live request still blocks")
	})
}

func TestAccessRequestPendingRace_SQLite(t *testing.T) {
	t.Parallel()
	runAccessRequestPendingRace(t, newCTAReviewSQLite(t))
}

func TestAccessRequestPendingRace_Postgres(t *testing.T) {
	t.Parallel()
	runAccessRequestPendingRace(t, newCTAReview(t))
}
