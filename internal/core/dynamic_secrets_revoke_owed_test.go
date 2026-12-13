// dynamic_secrets_revoke_owed_test.go — FIX-AUDIT-OUTAGE-NARROWING-1 (G18).
//
// RevokeLease drops the target credential first; that cannot be undone. Its
// dynamic_lease.revoked row is owed (ADR-112 Amendment 9, rules 2 and 9): the
// lease's revocation columns and a pending record of the row commit together, and
// a refused append leaves the record for the backfill. Before, #2406 failed the
// call when the row was refused (RevokeLease, RevokeLeasesForConfig and the
// bulk-revoke handlers all reported a revocation that had happened as failed) and
// kept no record to complete the trail from. These tests replace #2406's
// TestDynamicSecrets_RevokeLease_AuditWriteFailureIsNotSwallowed (and its bulk and
// _Postgres siblings), whose premise was that very failure.
//
// The outage is failAuditTxStorage (the event type is refused on every handle,
// transaction-scoped ones included). SQLite always; PostgreSQL with
// KEYORIX_TEST_PG_DSN.
package core

import (
	"fmt"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const leaseRevokedEvent = "dynamic_lease.revoked"

// leaseRevoked reports whether the lease row records the revocation with no error.
func (w *govWorld) leaseRevoked(leaseID string) bool {
	w.t.Helper()
	var l models.DynamicSecretLease
	require.NoError(w.t, w.f.dbA.Where("lease_id = ?", leaseID).First(&l).Error)
	return l.Status == "revoked" && l.RevokedAt != nil && l.RevokeError == ""
}

func (w *govWorld) leaseRole(leaseID string) string {
	w.t.Helper()
	var l models.DynamicSecretLease
	require.NoError(w.t, w.f.dbA.Where("lease_id = ?", leaseID).First(&l).Error)
	return l.RoleName
}

func (w *govWorld) droppedOnTarget(role string) bool {
	return slices.Contains(w.fake.Revoked, role)
}

func TestDynamicLeaseRevokeAuditRows_RevokeCommitsRowOwed(t *testing.T) {
	issue := func(w *govWorld, tag string) (*models.DynamicSecretConfig, string) {
		cfg := w.dynConfig(tag)
		issued, err := w.c.IssueLease(w.ctx, cfg.ID, 60, w.f.adminID)
		require.NoError(w.t, err)
		return cfg, issued.LeaseID
	}
	runGovRowKinds(t, []govRowKind{
		{
			name: "lease-revoke", eventType: leaseRevokedEvent, owed: true,
			setup: func(w *govWorld, tag string) govTarget {
				_, leaseID := issue(w, tag)
				role := w.leaseRole(leaseID)
				return govTarget{
					mutate:      func() error { return w.c.RevokeLease(w.ctx, leaseID, w.f.adminID, "manual") },
					committed:   func() bool { return w.leaseRevoked(leaseID) },
					afterOutage: func() { require.True(w.t, w.droppedOnTarget(role)) },
				}
			},
		},
		{
			// The bulk kill switch (REST/gRPC revoke-all): a refused per-lease row no
			// longer counts the lease as failed, so the call reports the revocation.
			name: "lease-revoke-all", eventType: leaseRevokedEvent, owed: true,
			setup: func(w *govWorld, tag string) govTarget {
				cfg, leaseID := issue(w, tag)
				return govTarget{
					mutate: func() error {
						revoked, failed, err := w.c.RevokeLeasesForConfig(w.ctx, cfg.ID, w.f.adminID, "incident")
						if err == nil && (revoked != 1 || failed != 0) {
							return fmt.Errorf("revoked=%d failed=%d, want 1 and 0", revoked, failed)
						}
						return err
					},
					committed: func() bool { return w.leaseRevoked(leaseID) },
				}
			},
		},
	})
}

// TestDynamicLeaseRevoke_LeaseRowGone_TargetDropRowStillOwed: the lease row is
// deleted between the target drop and the revocation write (a concurrent purge).
// RevokeLease reports it (#2836 review), and the target drop's row is owed all
// the same: a credential was dropped, so the trail must say so even while the
// audit log refuses the row. Red before: the row was refused, the no-match was
// reported, and nothing was queued.
func TestDynamicLeaseRevoke_LeaseRowGone_TargetDropRowStillOwed(t *testing.T) {
	run := func(t *testing.T, w *govWorld) {
		cfg := w.dynConfig("gone")
		issued, err := w.c.IssueLease(w.ctx, cfg.ID, 60, w.f.adminID)
		require.NoError(t, err)
		role := w.leaseRole(issued.LeaseID)
		vanishing := &leaseVanishingStorage{inner: w.c.storage, db: w.f.dbA}
		w.c.storage = vanishing.store()

		rows, pending := w.rows(leaseRevokedEvent), w.pending(leaseRevokedEvent)
		w.outage.arm(leaseRevokedEvent)
		err = w.c.RevokeLease(w.ctx, issued.LeaseID, w.f.adminID, "manual")
		fired := w.outage.fired()
		w.outage.arm("")
		require.True(t, vanishing.deleted, "the decorator never ran: the interleaving under test never happened")
		require.Positive(t, fired, "the outage never refused the row: the case is vacuous")
		require.ErrorContains(t, err, "deleted concurrently")
		require.True(t, w.droppedOnTarget(role), "the target drop happened before the row vanished")
		require.Equal(t, rows, w.rows(leaseRevokedEvent))
		require.EqualValues(t, 1, w.pending(leaseRevokedEvent)-pending,
			"the target drop's row must be owed although no lease row could record the revocation")

		written, err := w.c.BackfillPendingAuditEvents(w.ctx)
		require.NoError(t, err)
		require.Equal(t, 1, written)
		require.EqualValues(t, 1, w.rows(leaseRevokedEvent)-rows, "the backfill writes the owed row exactly once")
	}
	t.Run("sqlite", func(t *testing.T) { run(t, newGovWorld(t, newCTAReviewSQLite(t))) })
	t.Run("postgres", func(t *testing.T) { run(t, newGovWorld(t, newCTAReview(t))) })
}
