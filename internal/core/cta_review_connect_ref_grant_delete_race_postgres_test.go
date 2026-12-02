// cta_review_connect_ref_grant_delete_race_postgres_test.go — #4968.
//
// DeleteConnectRefGrant classifies a delete by the grants its transaction can
// see: deleting a connector's last grant unscopes the connector (every
// principal may read it), a widening that fails closed on an audit outage; any
// other delete is a revocation whose row is owed. Two replicas deleting a
// connector's last two grants at once each saw the other's grant (an
// uncommitted delete is invisible under READ COMMITTED), both ran as
// revocations, and the connector ended unscoped although the audit log refused
// both rows.
//
// The interleaving is forced, not raced: a one-shot callback on replica A's own
// connection starts B's delete just before A's DELETE statement, after A
// counted the connector's grants inside its transaction. B runs on its own
// goroutine (with the fix it waits on A's per-connector lock, which a
// synchronous beforeA would deadlock on); A continues once B has finished or is
// waiting on a lock.
package core

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/connect"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	localstore "github.com/keyorixhq/keyorix/internal/storage/store"
)

func TestCTAReview_DeleteLastTwoConnectRefGrants_CrossReplicaPostgres(t *testing.T) {
	t.Parallel()
	f := newCTAReview(t)

	outage := &auditOutage{}
	newReplica := func(db *gorm.DB) *KeyorixCore {
		c := NewKeyorixCore(failAuditTxStorage(localstore.NewLocalStorage(db), outage))
		c.SetAuthEncryptor(f.enc)
		c.SetConnectManager(connect.NewManager([]connect.Connector{fakeConnector{name: "race4968", val: "v"}}))
		c.SetConnectOwnership(map[string]ConnectOwnership{"race4968": {Scope: "project", ProjectID: f.projectID}})
		return c
	}
	coreA, coreB := newReplica(f.dbA), newReplica(f.dbB)

	role, err := f.setup.Storage().GetRoleByName(f.ctx, "project_viewer")
	require.NoError(t, err)
	g1 := &models.ConnectRefGrant{RoleID: role.ID, Connector: "race4968", RefPrefix: "a/"}
	g2 := &models.ConnectRefGrant{RoleID: role.ID, Connector: "race4968", RefPrefix: "b/"}
	require.NoError(t, f.setupDB.Create(g1).Error)
	require.NoError(t, f.setupDB.Create(g2).Error)
	grantsLeft := func() int64 {
		return f.countLive(&models.ConnectRefGrant{}, "connector = ?", "race4968")
	}

	// Both replicas' delete rows are refused: a revocation still commits (its
	// row owed), the widening must not.
	outage.arm(EventConnectRefGrantDelete)
	pendingBefore := f.countLive(&models.PendingAuditEvent{}, "event_type = ?", EventConnectRefGrantDelete)

	var (
		once  sync.Once
		fired bool
		errB  error
		bDone = make(chan struct{})
	)
	require.NoError(t, f.dbA.Callback().Delete().Before("gorm:delete").Register("cta-review:4968-before-delete", func(tx *gorm.DB) {
		if tx.Statement.Table != "connect_ref_grants" {
			return
		}
		once.Do(func() {
			fired = true
			go func() {
				defer close(bDone)
				errB = coreB.DeleteConnectRefGrant(f.ctx, f.adminID, g2.ID)
			}()
			deadline := time.Now().Add(10 * time.Second)
			for time.Now().Before(deadline) {
				select {
				case <-bDone:
					return
				default:
				}
				if f.lockWaiters() > 0 {
					return // B waits on a lock A holds: let A commit
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}))

	errA := coreA.DeleteConnectRefGrant(f.ctx, f.adminID, g1.ID)
	<-bDone
	outage.arm("")
	t.Logf("delete g1 (A) err=%v, delete g2 (B) err=%v", errA, errB)
	require.True(t, fired, "the hook must have started B's delete before A's DELETE")

	require.EqualValues(t, 1, grantsLeft(),
		"#4968: both of the connector's last two grants were deleted under an audit outage, so it is unscoped "+
			"(every principal may read it) although no widening row was written")
	switch {
	case errA == nil:
		require.ErrorIs(t, errB, ErrMutationAuditUnavailable, "the later delete is the widening one and must fail closed")
	default:
		require.ErrorIs(t, errA, ErrMutationAuditUnavailable, "the later delete is the widening one and must fail closed")
		require.NoError(t, errB)
	}
	require.EqualValues(t, 1, f.countLive(&models.PendingAuditEvent{}, "event_type = ?", EventConnectRefGrantDelete)-pendingBefore,
		"the delete that committed is a revocation: its refused row must be owed")
}
