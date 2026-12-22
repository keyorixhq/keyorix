// access_request_pending_race_test.go — #5781.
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
package core

import (
	"sync"
	"testing"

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
			wg.Add(1)
			go func() {
				defer wg.Done()
				c := f.coreA
				if i%2 == 1 {
					c = f.coreB
				}
				<-start
				_, errs[i] = c.RequestProjectAccess(f.ctx, f.projectID, u.ID, "", "burst")
			}()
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
}

func TestAccessRequestPendingRace_SQLite(t *testing.T) {
	t.Parallel()
	runAccessRequestPendingRace(t, newCTAReviewSQLite(t))
}

func TestAccessRequestPendingRace_Postgres(t *testing.T) {
	t.Parallel()
	runAccessRequestPendingRace(t, newCTAReview(t))
}
