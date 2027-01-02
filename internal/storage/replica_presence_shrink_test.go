package storage

// replica_presence_shrink_test.go — ADR-142 section 8 rule 4 after the switch:
// replicas that go away while others are overloaded must not leave every live
// replica reporting not_ready (the cap holds at every beat, not only when a
// replica switches), and a replica that stops removes its presence row.
// PostgreSQL only (KEYORIX_TEST_PG_DSN).

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/admission"
)

// stopReplicas makes the rows of reps stale, as if their processes were gone.
func stopReplicas(t *testing.T, db *replica, reps []*replica) {
	t.Helper()
	for _, rp := range reps {
		require.NoError(t, db.db.Exec("UPDATE replica_presence SET last_seen = now() - interval '1 minute' WHERE replica_id = ?", rp.p.ReplicaID()).Error)
	}
}

func splitOverloaded(reps []*replica) (over, ready []*replica) {
	for _, rp := range reps {
		if rp.r.Overloaded() {
			over = append(over, rp)
		} else {
			ready = append(ready, rp)
		}
	}
	return over, ready
}

func beatAll(t *testing.T, reps []*replica) {
	t.Helper()
	for _, rp := range reps {
		require.NoError(t, rp.r.Beat(context.Background()))
	}
}

func TestReadiness_ClusterShrinkKeepsAReadyReplica(t *testing.T) {
	t.Run("five flooded, the three ready ones go away: no live replica stays not_ready", func(t *testing.T) {
		dsn := migratedPostgres(t)
		reps := newReplicas(t, dsn, 5)
		floodAll(reps, 3*admission.EntryWindow)
		over, ready := splitOverloaded(reps)
		require.Len(t, over, 2, "setup: 2 of 5 overloaded")

		stopReplicas(t, over[0], ready)
		floodAll(over, 2*admission.EntryWindow) // the refusals go on over pinned connections
		beatAll(t, over)
		floodAll(over, 2*admission.EntryWindow)
		beatAll(t, over)
		require.Zero(t, countOverloaded(over), "live replicas: %d, overloaded (not ready): %d", len(over), countOverloaded(over))
	})

	t.Run("five flooded, one ready one goes away: one of the four stays overloaded", func(t *testing.T) {
		dsn := migratedPostgres(t)
		reps := newReplicas(t, dsn, 5)
		floodAll(reps, 3*admission.EntryWindow)
		over, ready := splitOverloaded(reps)
		require.Len(t, over, 2, "setup: 2 of 5 overloaded")

		stopReplicas(t, over[0], ready[:1])
		live := append(append([]*replica{}, over...), ready[1:]...)
		beatAll(t, live)
		beatAll(t, live)
		require.Equal(t, 1, countOverloaded(live), "with 4 live replicas at most one may report overloaded")
	})

	t.Run("no shrink: the overloaded replicas stay overloaded across beats", func(t *testing.T) {
		dsn := migratedPostgres(t)
		reps := newReplicas(t, dsn, 5)
		floodAll(reps, 3*admission.EntryWindow)
		require.Equal(t, 2, countOverloaded(reps))
		beatAll(t, reps)
		beatAll(t, reps)
		require.Equal(t, 2, countOverloaded(reps), "a beat reset an overloaded replica the cap still allows")
	})

	t.Run("a replica that stops removes its presence row", func(t *testing.T) {
		dsn := migratedPostgres(t)
		reps := newReplicas(t, dsn, 2)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		reps[0].r.Run(ctx, reps[0].p, t.Logf)
		var n int64
		require.NoError(t, reps[1].db.Raw("SELECT count(*) FROM replica_presence WHERE replica_id = ?", reps[0].p.ReplicaID()).Scan(&n).Error)
		require.Zero(t, n, "the stopped replica still counts as live for the others")
	})
}
