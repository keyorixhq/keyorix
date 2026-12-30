package core

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/pgdsn"
)

// TestBindAuditDeployment_SameProcessPurgeInMintWindow runs a retention purge
// in the minting process itself, after the mint has drawn its id and before
// its transaction commits. The mint then loses the anchor compare-and-set
// (the purge moved the anchor) and binds again, or fails outright and the
// next start binds. Either way the id the purge saw in that window was never
// committed: the purge must not sign the anchor under it, and the trail must
// verify bound, online and offline, once a mint commits.
//
// The purge runs from the minting core's clock: armed by the "read" hook, it
// fires on the mint's next clock read, the marker's event time, which is
// after the id is drawn and before the transaction on both backends (on
// SQLite the transaction holds the only write lock, so the purge cannot run
// inside it).
func TestBindAuditDeployment_SameProcessPurgeInMintWindow(t *testing.T) {
	injected := errors.New("injected mint failure")
	for _, tc := range []struct{ name, failAt string }{
		{name: "cas-lost"},
		{name: "mint-fails", failAt: "marker"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mintBackends(t, func(t *testing.T, newWorld func(t *testing.T) *mintWorld) {
				ctx := context.Background()
				w := newWorld(t)
				seedAnchoredUnboundTrail(t, w)

				mint := w.core(true)
				var armed, purging bool
				var purged int64
				var purgeErr error
				clock := mint.now
				mint.now = func() time.Time {
					if armed && !purging {
						armed, purging = false, true
						pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
						r, err := mint.PurgeAuditLogs(pctx, AuditLogRetentionConfig{RetentionDays: 30})
						cancel()
						purging = false
						if err != nil {
							purgeErr = err
						} else {
							purged = r.DeletedCount
						}
					}
					return clock()
				}
				mint.auditDeploymentMintHook = func(s string) error {
					switch {
					case s == "read" && purged == 0 && purgeErr == nil:
						armed = true
					case s == tc.failAt:
						return injected
					}
					return nil
				}
				b, err := mint.BindAuditDeployment(ctx)
				require.NoError(t, purgeErr)
				require.Equal(t, int64(3), purged, "the purge must run inside the mint's window")
				if tc.failAt != "" {
					require.ErrorIs(t, err, injected)
					assert.Empty(t, w.state().row, "the failed mint stores no id")
					assert.Empty(t, mint.AuditDeploymentFingerprint(), "the failed mint leaves the process unbound")
					b, err = w.core(true).BindAuditDeployment(ctx) // the next start
				}
				require.NoError(t, err)
				require.Empty(t, b.Refused)
				require.True(t, b.Minted)
				assert.Equal(t, int64(1), w.state().markers)
				w.verify(true, true)
			})
		})
	}
}

// seedAnchoredUnboundTrail leaves w an unbound, keyed trail with a retention
// anchor, a checkpoint over it, a verification state row and three more rows
// a 30-day purge removes.
func seedAnchoredUnboundTrail(t *testing.T, w *mintWorld) {
	t.Helper()
	ctx := context.Background()
	c := w.core(true)
	now := time.Now().UTC()
	for i := range 3 {
		logChainedEvent(t, c, "secret.read", now.AddDate(0, 0, -(50+i)))
	}
	for i := range 3 {
		logChainedEvent(t, c, "secret.read", now.AddDate(0, 0, -(35+i)))
	}
	for range 4 {
		logChainedEvent(t, c, "secret.read", now)
	}
	_, written, err := c.WriteAuditCheckpoint(ctx)
	require.NoError(t, err)
	require.True(t, written)
	res, err := c.PurgeAuditLogs(ctx, AuditLogRetentionConfig{RetentionDays: 45})
	require.NoError(t, err)
	require.Equal(t, int64(3), res.DeletedCount)
	_, written, err = c.WriteAuditCheckpoint(ctx)
	require.NoError(t, err)
	require.True(t, written)
	c.SetAuditIncrementalVerification(time.Hour, 1)
	_, err = c.RunAuditVerificationTick(ctx)
	require.NoError(t, err)
	w.verify(true, false)
}

// TestBindAuditDeployment_PurgeHeldBackByMintCommit is the PostgreSQL
// interleaving at the other end of the mint's window: a retention purge in the
// minting process starts while the mint's transaction is open, waits on the
// audit-chain lock the marker append holds, and runs on the moment the mint
// commits, before the process has taken the id. It must authenticate and sign
// the anchor under the id that committed (it waits for the process to take
// it), not under the unbound binding: otherwise it drops the anchor's purged
// count and overwrites the mint's v3 anchor with a v2 one, and the bound trail
// reads BROKEN. SQLite has no such interleaving: the mint's transaction holds
// the only write lock and a purge that read before the commit cannot write
// after it.
func TestBindAuditDeployment_PurgeHeldBackByMintCommit(t *testing.T) {
	mintBackends(t, func(t *testing.T, newWorld func(t *testing.T) *mintWorld) {
		if !strings.HasSuffix(t.Name(), "/postgres") {
			t.Skip("PostgreSQL only: on SQLite a purge cannot wait inside its transaction for the mint's commit")
		}
		ctx := context.Background()
		w := newWorld(t)
		seedAnchoredUnboundTrail(t, w)
		// The minting process's own pool, tagged so the probe counts only its
		// backends (the database is shared with parallel packages) and sized
		// like a server's: the test default (2) is taken by the mint's
		// transaction and its lock session, and the purge would wait for a
		// connection instead of the lock.
		appName := pgdsn.UniqueApplicationName("kx_mint_gap")
		probe := w.open()
		lockWaiters := func() int64 {
			var n int64
			require.NoError(t, probe.WithContext(ctx).Raw("SELECT count(*) FROM pg_stat_activity WHERE application_name = ? AND wait_event_type = 'Lock'", appName).Scan(&n).Error)
			return n
		}
		db := pgOpen(t, pgdsn.WithApplicationName(w.dsn, appName))
		sqlDB, err := db.DB()
		require.NoError(t, err)
		sqlDB.SetMaxOpenConns(8)
		mint := NewKeyorixCore(store.NewLocalStorage(db))
		mint.SetAuditCheckpointKey(mintTestKey, "v1")
		done := make(chan struct{})
		var started bool
		var purged int64
		var purgeErr error
		mint.auditDeploymentMintHook = func(s string) error {
			switch {
			case s == "marker" && !started:
				started = true
				go func() {
					defer close(done)
					pctx, cancel := context.WithTimeout(ctx, time.Minute)
					defer cancel()
					r, err := mint.PurgeAuditLogs(pctx, AuditLogRetentionConfig{RetentionDays: 30})
					if err != nil {
						purgeErr = err
						return
					}
					purged = r.DeletedCount
				}()
				// The purge must be waiting on the lock before the mint goes on.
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
					require.FailNow(t, "the purge must wait for the mint's commit", "it ended first: purged %d, err %v", purged, purgeErr)
				default:
				}
			case s == "committed" && started:
				// Let the released purge run through the window if nothing
				// holds it back; with the fix it waits for this hook to return.
				select {
				case <-done:
				case <-time.After(2 * time.Second):
				}
			}
			return nil
		}
		b, err := mint.BindAuditDeployment(ctx)
		require.NoError(t, err)
		require.True(t, started)
		<-done
		require.NoError(t, purgeErr)
		require.Equal(t, int64(3), purged)
		require.Empty(t, b.Refused)
		require.True(t, b.Minted)
		assert.Equal(t, int64(1), w.state().markers)
		w.verify(true, true)
	})
}

// TestBindAuditDeployment_SealsUntrustedAfterReadRefuses: the seal record
// turns untrusted between the mint's reads and its last seal load (the one
// in prepareAuditVerifyStateSave). The mint must sign under the binding that
// load produced and refuse, not sign and bind under the list authenticated
// before it.
func TestBindAuditDeployment_SealsUntrustedAfterReadRefuses(t *testing.T) {
	mintBackends(t, func(t *testing.T, newWorld func(t *testing.T) *mintWorld) {
		ctx := context.Background()
		w := newWorld(t)
		seedAnchoredUnboundTrail(t, w)
		mint := w.core(true)
		mint.auditDeploymentMintHook = func(s string) error {
			if s == "read" {
				require.NoError(t, w.open().WithContext(ctx).Save(&models.SystemMetadata{Key: auditSealsKey, Value: "garbage-not-a-seal-record"}).Error)
			}
			return nil
		}
		_, err := mint.BindAuditDeployment(ctx)
		require.ErrorIs(t, err, ErrAuditSealsUntrusted)
		assert.Empty(t, w.state().row)
		assert.Empty(t, mint.AuditDeploymentFingerprint())
	})
}
