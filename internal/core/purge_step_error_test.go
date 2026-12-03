package core

// purge_step_error_test.go — #4969: a failed step of PurgeExpiredSoftDeletes
// reports its own error, and the other steps and the data.purged row still
// commit. Red on main on PostgreSQL: the steps ran bare in the purge's
// transaction, so a step whose failed statement aborted it made every later
// statement fail too, the data.purged row could not be written, and the call
// reported ErrMutationAuditUnavailable with nothing purged. The failed
// statement here is a duplicate-key insert through the step's own handle. On
// SQLite a failed statement does not abort the transaction, so that leg fails on
// main only because the error did not name the step.

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	localstore "github.com/keyorixhq/keyorix/internal/storage/store"
)

func TestPurgeExpiredSoftDeletes_FailedStepReportsItsOwnError(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) { purgeFailedStepReportsItsOwnError(t, newCTAReviewSQLite(t)) })
	t.Run("postgres", func(t *testing.T) { purgeFailedStepReportsItsOwnError(t, newCTAReview(t)) })
}

func purgeFailedStepReportsItsOwnError(t *testing.T, f *ctaReview) {
	ctx := context.Background()
	u := f.user("purge4969", "")
	require.NoError(t, f.setupDB.Delete(&models.User{}, u.ID).Error)
	env, err := f.setup.CreateEnvironment(ctx, f.projectID, "purge4969-env")
	require.NoError(t, err)
	require.NoError(t, f.setupDB.Delete(&models.Environment{}, env.ID).Error)
	existing := &models.ConnectRefGrant{RoleID: 1, Connector: "purge4969"}
	require.NoError(t, f.setupDB.Create(existing).Error)

	c := NewKeyorixCore(hooked(localstore.NewLocalStorage(f.dbA), &storeHooks{
		WrapTx: true,
		PurgeDeletedProjectsBefore: func(next storage.Storage, ctx context.Context, _ time.Time) (int64, error) {
			// A failing statement through the step's own handle (on PostgreSQL it
			// aborts the transaction it runs in).
			_, err := next.CreateConnectRefGrant(ctx, &models.ConnectRefGrant{ID: existing.ID, RoleID: 1, Connector: "purge4969"})
			if err == nil {
				err = errors.New("the duplicate-key insert unexpectedly succeeded")
			}
			return 0, fmt.Errorf("fault-injected project purge: %w", err)
		},
	}))
	audited := func() int64 {
		return f.countLive(&models.AuditEvent{}, "event_type = ?", "data.purged")
	}
	before := audited()

	res, err := c.PurgeExpiredSoftDeletes(ctx, time.Now().Add(time.Hour))
	t.Logf("result=%+v err=%v", res, err)
	require.Error(t, err, "the failed project step must be reported")
	require.NotErrorIs(t, err, ErrMutationAuditUnavailable,
		"#4969: the failed step's error was replaced by audit-unavailable (the later statements failed in the aborted transaction)")
	require.ErrorContains(t, err, "fault-injected project purge", "the step's own error must be returned")
	require.ErrorContains(t, err, "projects", "the error must name the failed step")
	require.EqualValues(t, 1, res.Users, "the user step before the failed one must still purge")
	require.EqualValues(t, 1, res.Environments, "the environment step after the failed one must still purge")
	require.Zero(t, res.Projects)
	require.Zero(t, f.countLive(&models.User{}, "id = ?", u.ID), "the purged user must be gone")
	require.Zero(t, f.countLive(&models.Environment{}, "id = ?", env.ID), "the purged environment must be gone")
	require.EqualValues(t, 1, audited()-before, "the purge that removed records commits with its data.purged row")
}
