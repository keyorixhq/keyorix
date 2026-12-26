package core

// break_glass_degraded_not_member_test.go — REVFIX-6166-1 (review LOW-2 on #6166).
//
// grantBreakGlassTx re-checks membership under the lock on the degraded path too
// (INFOSEC-LIVENESS-RECHECK-1, C11). A member removed between the normal attempt and the
// degraded one is refused there, and that refusal must reach the caller as
// ErrBreakGlassNotProjectMember, not as ErrBreakGlassUnrecordable with the "database is
// failing, run recover-admin" text and a SECURITY log line.

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	localstore "github.com/keyorixhq/keyorix/internal/storage/store"
)

func TestBreakGlass_DegradedAttemptRefusesRemovedMemberAsNotMember(t *testing.T) {
	run := func(t *testing.T, f *ctaReview) {
		u := f.user("bgd-removed", "project_viewer")
		viewer, err := f.setup.Storage().GetRoleByName(f.ctx, "project_viewer")
		require.NoError(t, err)

		// The normal attempt's audit append fails, which sends the activation to the
		// degraded path; that attempt's first lock removes the member inside its own
		// transaction, as a RemoveProjectMember committed in between would have.
		var auditRefused, removed atomic.Bool
		st := hooked(localstore.NewLocalStorage(f.dbA), &storeHooks{
			WrapTx: true,
			LogAuditEvent: func(next storage.Storage, ctx context.Context, e *models.AuditEvent) error {
				if !auditRefused.Load() {
					auditRefused.Store(true)
					return errors.New("injected: audit append refused")
				}
				return next.LogAuditEvent(ctx, e)
			},
			LockUserForUpdate: func(next storage.Storage, ctx context.Context, id uint) (*models.User, error) {
				if id == u.ID && auditRefused.Load() && !removed.Load() {
					removed.Store(true)
					if err := next.RemoveRole(ctx, u.ID, viewer.ID, storage.Scope{ProjectID: f.projectID}); err != nil {
						return nil, err
					}
				}
				return next.LockUserForUpdate(ctx, id)
			},
		})
		c := NewKeyorixCore(st)
		c.SetBreakGlassPolicy(BreakGlassPolicy{Enabled: true, EmergencyRole: "project_developer", DefaultTTL: time.Hour, MaxTTL: 4 * time.Hour})

		a, err := c.ActivateBreakGlass(context.Background(), f.projectID, u.ID, "production outage, paging incident commander now", "")
		require.True(t, auditRefused.Load(), "the normal attempt's audit append must be reached")
		require.True(t, removed.Load(), "the degraded attempt must be reached")
		require.Nil(t, a)
		require.ErrorIs(t, err, ErrBreakGlassNotProjectMember)
		require.NotErrorIs(t, err, ErrBreakGlassUnrecordable, "a refusal is not a database failure: %v", err)

		var activations int64
		require.NoError(t, f.dbA.Model(&models.BreakGlassActivation{}).Where("user_id = ?", u.ID).Count(&activations).Error)
		require.Zero(t, activations, "no activation row")
	}
	t.Run("sqlite", func(t *testing.T) { run(t, newCTAReviewSQLite(t)) })
	t.Run("postgres", func(t *testing.T) { run(t, newCTAReview(t)) })
}
