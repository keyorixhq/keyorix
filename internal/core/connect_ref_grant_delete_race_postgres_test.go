// connect_ref_grant_delete_race_postgres_test.go — #4968: two concurrent deletes of
// a connector's last two ref-grants must not both run as revocations.
//
// A connector with ref-grants is scoped to the granted roles; with none it is open
// to everyone. Deleting a grant while another remains narrows access (a revocation,
// its audit row owed); deleting the last one widens it and fails closed. Each delete
// classifies itself by counting the OTHER grants inside its transaction, and on
// Postgres neither transaction sees the other's uncommitted delete, so without a
// per-connector lock both count one other grant, both run as revocations and the
// connector ends open with the widening never classified as such.
//
// PostgreSQL only: SQLite serializes write transactions.
package core

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/connect"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	localstore "github.com/keyorixhq/keyorix/internal/storage/store"
)

func TestDeleteConnectRefGrant_LastTwoConcurrent_ExactlyOneIsTheWideningDelete_Postgres(t *testing.T) {
	t.Parallel()
	dsn, setupDB := newPGLastAdminSchemaDSN(t)
	require.NoError(t, setupDB.AutoMigrate(&models.ConnectRefGrant{}))
	g1 := models.ConnectRefGrant{RoleID: 1, Connector: "race", RefPrefix: "a/"}
	g2 := models.ConnectRefGrant{RoleID: 2, Connector: "race", RefPrefix: "b/"}
	require.NoError(t, setupDB.Create(&g1).Error)
	require.NoError(t, setupDB.Create(&g2).Error)
	closePG(setupDB)

	newReplica := func() *KeyorixCore {
		c := NewKeyorixCore(localstore.NewLocalStorage(pgOpen(t, dsn)))
		c.SetConnectManager(connect.NewManager([]connect.Connector{fakeConnector{name: "race", val: "v"}}))
		c.SetConnectOwnership(map[string]ConnectOwnership{"race": {Scope: "platform"}})
		return c
	}
	replicaA, replicaB := newReplica(), newReplica()

	// Hold g1's row so replica A's delete of g1 stalls AFTER it counted the other
	// grants (g2) and BEFORE it commits; replica B then runs its whole delete of g2
	// while A is in flight, which is the interleaving of the bug.
	holder := pgOpen(t, dsn).Begin()
	require.NoError(t, holder.Error)
	require.NoError(t, holder.Exec("SELECT id FROM connect_ref_grants WHERE id = ? FOR UPDATE", g1.ID).Error)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	var errA, errB error
	wg.Add(1)
	go func() {
		defer wg.Done()
		errA = replicaA.DeleteConnectRefGrant(ctx, 1, g1.ID)
	}()
	time.Sleep(750 * time.Millisecond) // A is now blocked on g1's row lock
	wg.Add(1)
	go func() {
		defer wg.Done()
		errB = replicaB.DeleteConnectRefGrant(ctx, 1, g2.ID)
	}()
	time.Sleep(750 * time.Millisecond) // B has run (main) or waits for A's connector lock (fixed)
	require.NoError(t, holder.Rollback().Error)
	wg.Wait()

	require.NoError(t, errA)
	require.NoError(t, errB)

	check := pgOpen(t, dsn)
	var left int64
	require.NoError(t, check.Model(&models.ConnectRefGrant{}).Where("connector = ?", "race").Count(&left).Error)
	require.Zero(t, left, "both deletes commit: neither fails here, the connector ends open")

	var events []models.AuditEvent
	require.NoError(t, check.Where("event_type = ?", EventConnectRefGrantDelete).Find(&events).Error)
	require.Len(t, events, 2, "one audit row per delete")
	widening := 0
	for _, e := range events {
		if strings.Contains(e.Description, "has no ref-grants left") {
			widening++
		}
	}
	require.Equal(t, 1, widening, "exactly one of the two deletes is the connector's last: it must have run as the widening, fail-closed delete (#4968)")
}
