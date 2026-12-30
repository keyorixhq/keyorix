package core

// AUDIT-PURGE-ANCHOR-CAS-1: a retention purge's anchor write is a
// compare-and-set against the bound state (purgeAnchorBindingMoved).
//
// L1: a purge on a replica that is still unbound, racing another replica's
// first-start mint, must never store an unbound anchor after the mint's
// binding marker committed: the offline verifier holds the newest anchor to
// its v3 form after the marker, and the trail would read BROKEN until the next
// re-sign. Each replica is its own core on its own *gorm.DB.

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/pgdsn"
)

// casReplica is a keyed core on its own connection pool to w's database,
// sized like a server's pool on PostgreSQL.
func casReplica(t *testing.T, db *gorm.DB) *KeyorixCore {
	t.Helper()
	if sqlDB, err := db.DB(); err == nil && db.Dialector.Name() == "postgres" {
		sqlDB.SetMaxOpenConns(8)
	}
	c := NewKeyorixCore(store.NewLocalStorage(db))
	c.SetAuditCheckpointKey(mintTestKey, "v1")
	return c
}

// requireBoundAnchor asserts the stored retention anchor names deployment fp.
func requireBoundAnchor(t *testing.T, w *mintWorld, fp string) {
	t.Helper()
	val, found, err := w.core(true).storage.GetSystemMetadata(context.Background(), auditRetentionAnchorKey)
	require.NoError(t, err)
	require.True(t, found)
	a, ok := parseAuditRetentionAnchor(val)
	require.True(t, ok, "the stored anchor parses")
	require.NotEmpty(t, a.deployment, "the purge stored an unbound anchor after the binding marker")
	assert.Equal(t, fp, auditDeploymentFingerprint(a.deployment))
}

// TestPurgeAuditLogs_ReplicaMintBetweenSealLoadAndAnchor: replica B's purge
// loads the seals (and adopts no id: none is stored), replica A mints and
// commits, then B's purge transaction runs. B must not sign the anchor
// unbound over A's v3 anchor; it starts over, adopts A's id and signs bound.
// SQLite and PostgreSQL (on SQLite the purge transaction holds the only write
// lock, so the mint cannot commit inside it; this is SQLite's whole window).
func TestPurgeAuditLogs_ReplicaMintBetweenSealLoadAndAnchor(t *testing.T) {
	mintBackends(t, func(t *testing.T, newWorld func(t *testing.T) *mintWorld) {
		ctx := context.Background()
		w := newWorld(t)
		seedAnchoredUnboundTrail(t, w)
		minter := casReplica(t, w.open())
		purger := casReplica(t, w.open())
		var minted *AuditDeploymentBinding
		var mintErr error
		purger.auditPurgeHook = func(step string) {
			if step == "seals-loaded" && minted == nil && mintErr == nil {
				require.Empty(t, purger.AuditDeploymentFingerprint(), "the purge must start unbound")
				minted, mintErr = minter.BindAuditDeployment(ctx)
			}
		}
		r, err := purger.PurgeAuditLogs(ctx, AuditLogRetentionConfig{RetentionDays: 30})
		require.NoError(t, mintErr)
		require.NotNil(t, minted)
		require.True(t, minted.Minted)
		require.NoError(t, err)
		require.Equal(t, int64(3), r.DeletedCount)
		assert.Equal(t, minted.Fingerprint, purger.AuditDeploymentFingerprint(), "the purge adopted the minted id")
		w.verify(true, true)
		requireBoundAnchor(t, w, minted.Fingerprint)
	})
}

// TestPurgeAuditLogs_ReplicaMintInsidePurgeTransactionPostgres forces, with
// the GUARD-5 driver (interleave_sync_points_test.go), the ordering
// B-check, A-check, A-act, B-act: replica B's purge has loaded the seals
// unbound and opened its transaction (paused at its legal-hold read, before
// the audit-chain lock), replica A's mint runs to its commit, then B goes on.
// B reads A's committed id under the lock and must start over bound.
func TestPurgeAuditLogs_ReplicaMintInsidePurgeTransactionPostgres(t *testing.T) {
	mintBackends(t, func(t *testing.T, newWorld func(t *testing.T) *mintWorld) {
		if !strings.HasSuffix(t.Name(), "/postgres") {
			t.Skip("PostgreSQL only: the driver pauses a replica inside its transaction, which on SQLite holds the only write lock")
		}
		ctx := context.Background()
		w := newWorld(t)
		seedAnchoredUnboundTrail(t, w)
		minter := casReplica(t, w.open())
		purgerDB := w.open()
		purger := casReplica(t, purgerDB)
		spB := newSyncPoint(t, purgerDB, "PurgeAuditLogs", "query", "legal_holds")
		var minted *AuditDeploymentBinding
		var purged *PurgeAuditLogsResult
		spA, spB := interleavePauseB(spB)
		res := runInterleaving(t, orderBAAaBa, spA, spB,
			func() (err error) { minted, err = minter.BindAuditDeployment(ctx); return err },
			func() (err error) {
				purged, err = purger.PurgeAuditLogs(ctx, AuditLogRetentionConfig{RetentionDays: 30})
				return err
			},
		)
		requireForced(t, res)
		require.NoError(t, res.ErrA)
		require.NoError(t, res.ErrB)
		require.True(t, minted.Minted)
		require.Equal(t, int64(3), purged.DeletedCount)
		w.verify(true, true)
		requireBoundAnchor(t, w, minted.Fingerprint)
	})
}

// TestPurgeAuditLogs_ReplicaPurgeHeldBackByOtherReplicasMintPostgres: replica
// B's purge starts while replica A's mint transaction is open, waits on the
// audit-chain lock A's marker append holds, and runs the moment A commits. It
// read the old anchor before the lock; under the lock it must see A's id and
// start over bound, not overwrite A's v3 anchor with an unbound one.
func TestPurgeAuditLogs_ReplicaPurgeHeldBackByOtherReplicasMintPostgres(t *testing.T) {
	mintBackends(t, func(t *testing.T, newWorld func(t *testing.T) *mintWorld) {
		if !strings.HasSuffix(t.Name(), "/postgres") {
			t.Skip("PostgreSQL only: on SQLite the purge cannot open its transaction while the mint's is open")
		}
		ctx := context.Background()
		w := newWorld(t)
		seedAnchoredUnboundTrail(t, w)
		minter := casReplica(t, w.open())
		// B's pool is tagged so the probe counts only its backends (the
		// database is shared with parallel packages).
		appName := pgdsn.UniqueApplicationName("kx_purge_cas")
		purger := casReplica(t, pgOpen(t, pgdsn.WithApplicationName(w.dsn, appName)))
		probe := w.open()
		lockWaiters := func() int64 {
			var n int64
			require.NoError(t, probe.WithContext(ctx).Raw("SELECT count(*) FROM pg_stat_activity WHERE application_name = ? AND wait_event_type = 'Lock'", appName).Scan(&n).Error)
			return n
		}
		done := make(chan struct{})
		var started bool
		var purged *PurgeAuditLogsResult
		var purgeErr error
		minter.auditDeploymentMintHook = func(s string) error {
			if s != "marker" || started {
				return nil
			}
			started = true
			go func() {
				defer close(done)
				pctx, cancel := context.WithTimeout(ctx, time.Minute)
				defer cancel()
				purged, purgeErr = purger.PurgeAuditLogs(pctx, AuditLogRetentionConfig{RetentionDays: 30})
			}()
			require.Eventually(t, func() bool {
				select {
				case <-done:
					return true
				default:
					return lockWaiters() > 0
				}
			}, 30*time.Second, 10*time.Millisecond, "the purge must wait on the audit-chain lock the marker append holds")
			select {
			case <-done:
				require.FailNow(t, "the purge must wait for the mint's commit", "it ended first: %v", purgeErr)
			default:
			}
			return nil
		}
		b, err := minter.BindAuditDeployment(ctx)
		require.NoError(t, err)
		require.True(t, started)
		<-done
		require.NoError(t, purgeErr)
		require.Equal(t, int64(3), purged.DeletedCount)
		require.True(t, b.Minted)
		w.verify(true, true)
		requireBoundAnchor(t, w, b.Fingerprint)
	})
}
