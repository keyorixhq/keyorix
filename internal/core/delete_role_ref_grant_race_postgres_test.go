// delete_role_ref_grant_race_postgres_test.go — T02: DeleteRole's ref-grant
// cascade takes the connect-ref-grant lock of every connector it touches.
//
// Connector "race-t02" has two grants: g1 held by a custom role, g2 by
// project_viewer. Replica A deletes the role (its cascade removes g1) while
// replica B deletes g2. Whichever commits second leaves the connector with no
// grant, which opens it to every principal, so exactly one of the two must run
// as the widening. Without the lock, B counts g1 (A's delete is not committed),
// runs as a revocation, and A, which never classified the cascade, runs as one
// too: the connector ends open and nothing was treated as a widening.
//
// The interleaving is forced: a third connection holds g1's row, so A stalls on
// its cascade DELETE after it classified the delete; B then runs (without the
// fix) or waits on A's connector lock (with it).
//
// PostgreSQL only: SQLite serializes write transactions.
package core

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestDeleteRole_RefGrantCascadeConcurrentWithLastGrantDelete_ExactlyOneWidens_Postgres(t *testing.T) {
	t.Parallel()
	f := newCTAReview(t)
	const connector = "race-t02"

	role := models.Role{Name: "t02-race", NameFolded: "t02-race"}
	require.NoError(t, f.setupDB.Create(&role).Error)
	viewer, err := f.setup.Storage().GetRoleByName(f.ctx, "project_viewer")
	require.NoError(t, err)
	g1 := models.ConnectRefGrant{RoleID: role.ID, Connector: connector, RefPrefix: "a/"}
	g2 := models.ConnectRefGrant{RoleID: viewer.ID, Connector: connector, RefPrefix: "b/"}
	require.NoError(t, f.setupDB.Create(&g1).Error)
	require.NoError(t, f.setupDB.Create(&g2).Error)

	holder := f.setupDB.Begin()
	require.NoError(t, holder.Error)
	defer holder.Rollback()
	require.NoError(t, holder.Exec("SELECT id FROM connect_ref_grants WHERE id = ? FOR UPDATE", g1.ID).Error)
	var holderPID int64
	require.NoError(t, holder.Raw("SELECT pg_backend_pid()").Scan(&holderPID).Error)
	blockedBy := func(pid int64) []int64 {
		var pids []int64
		require.NoError(t, f.setupDB.Raw("SELECT pid FROM pg_stat_activity WHERE ? = ANY(pg_blocking_pids(pid))", pid).Scan(&pids).Error)
		return pids
	}

	ctx, cancel := context.WithTimeout(f.ctx, 60*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	var errA, errB error
	bDone := make(chan struct{})
	wg.Go(func() { errA = f.coreA.DeleteRole(ctx, f.adminID, role.ID) })
	// Barrier 1: A has classified the cascade and waits on g1's row.
	var aPID int64
	require.Eventually(t, func() bool {
		if pids := blockedBy(holderPID); len(pids) > 0 {
			aPID = pids[0]
			return true
		}
		return false
	}, 30*time.Second, 5*time.Millisecond, "replica A never blocked on g1's row lock")
	wg.Go(func() {
		defer close(bDone)
		errB = f.coreB.DeleteConnectRefGrant(ctx, f.adminID, g2.ID)
	})
	// Barrier 2: B has run (no lock) or waits on A's connector lock.
	require.Eventually(t, func() bool {
		select {
		case <-bDone:
			return true
		default:
			return len(blockedBy(aPID)) > 0
		}
	}, 30*time.Second, 5*time.Millisecond, "replica B neither finished nor blocked on replica A")
	require.NoError(t, holder.Rollback().Error)
	wg.Wait()

	require.NoError(t, errA)
	require.NoError(t, errB)
	require.Zero(t, f.countLive(&models.ConnectRefGrant{}, "connector = ?", connector), "both deletes commit; the connector ends open")

	var events []models.AuditEvent
	require.NoError(t, f.setupDB.Where("event_type = ?", EventConnectRefGrantDelete).Find(&events).Error)
	widening := 0
	for _, e := range events {
		if strings.Contains(e.Description, fmt.Sprintf("connector %q has no ref-grants left", connector)) {
			widening++
		}
	}
	require.Equal(t, 1, widening, "exactly one of the two deletes leaves %s with no grant: it must have run as the widening, fail-closed delete", connector)
}
