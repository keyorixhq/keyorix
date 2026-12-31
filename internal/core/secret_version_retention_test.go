package core

// secret_version_retention_test.go — INFOSEC-VERSION-RETENTION-1: the optional
// version limit (secrets.keep_versions / a project's keep_versions), on SQLite and on
// PostgreSQL (set KEYORIX_TEST_PG_DSN; the Postgres leg skips without it).
// PurgeOldSecretVersions is in secret_version_purge_test.go.

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func intPtr(n int) *int { return &n }

func (w *smaWorld) versionNumbers(id uint) []int {
	w.t.Helper()
	var out []int
	require.NoError(w.t, w.db.Model(&models.SecretVersion{}).Where("secret_node_id = ?", id).
		Order("version_number").Pluck("version_number", &out).Error)
	return out
}

// writeVersions stores n new versions of id: rotations, updates and one rollback,
// so every version-writing path is exercised.
func (w *smaWorld) writeVersions(id uint, n int) {
	w.t.Helper()
	for i := range n {
		var err error
		switch i % 3 {
		case 0:
			_, err = w.c.RotateSecret(w.ctx, id, []byte("rotated"), w.f.adminID, "admin")
		case 1:
			_, err = w.c.UpdateSecret(w.ctx, &UpdateSecretRequest{ID: id, Value: []byte("updated"), UpdatedBy: "admin"})
		default:
			_, err = w.c.RollbackSecret(w.ctx, id, w.versionNumbers(id)[0], w.f.adminID, "admin")
		}
		require.NoError(w.t, err, "write %d", i)
	}
}

func TestVersionLimit_DefaultKeepsEveryVersion(t *testing.T) {
	smaBackends(t, func(t *testing.T, w *smaWorld) {
		s := w.secret("vl-default")
		w.writeVersions(s.ID, 6)
		assert.Equal(t, []int{1, 2, 3, 4, 5, 6, 7}, w.versionNumbers(s.ID))
		assert.Zero(t, w.auditRows(EventSecretVersionsPruned, s.ID))
	})
}

func TestVersionLimit_GlobalPrunesExactlyTheOlderVersions(t *testing.T) {
	smaBackends(t, func(t *testing.T, w *smaWorld) {
		require.NoError(t, w.c.SetDefaultKeepVersions(intPtr(3)))
		s := w.secret("vl-global")
		other := w.secret("vl-global-other")
		require.NoError(t, w.db.Model(&models.Project{}).Where("id = ?", w.f.projectID).Update("keep_versions", nil).Error)

		w.writeVersions(s.ID, 2) // 3 versions: at the limit, nothing removed
		assert.Equal(t, []int{1, 2, 3}, w.versionNumbers(s.ID))
		assert.Zero(t, w.auditRows(EventSecretVersionsPruned, s.ID))

		w.writeVersions(s.ID, 4) // versions 4..7; each write removes one
		assert.Equal(t, []int{5, 6, 7}, w.versionNumbers(s.ID))
		assert.Equal(t, int64(4), w.auditRows(EventSecretVersionsPruned, s.ID), "one count-only row per pruning write")

		assert.Equal(t, []int{1}, w.versionNumbers(other.ID), "another secret is untouched")

		var row models.AuditEvent
		require.NoError(t, w.db.Where("event_type = ? AND secret_node_id = ?", EventSecretVersionsPruned, s.ID).First(&row).Error)
		assert.Contains(t, row.Description, "removed 1 old version(s)")
		assert.NotContains(t, row.Description, "rotated")
		assert.NotContains(t, row.Description, "updated")
	})
}

func TestVersionLimit_ProjectValueWinsOverGlobal(t *testing.T) {
	smaBackends(t, func(t *testing.T, w *smaWorld) {
		require.NoError(t, w.c.SetDefaultKeepVersions(intPtr(5)))
		p, err := w.c.SetProjectKeepVersions(w.ctx, w.f.projectID, intPtr(2))
		require.NoError(t, err)
		require.NotNil(t, p.KeepVersions)
		assert.Equal(t, 2, *p.KeepVersions)

		s := w.secret("vl-project")
		w.writeVersions(s.ID, 4)
		assert.Equal(t, []int{4, 5}, w.versionNumbers(s.ID))

		// null: the project follows the global value (5) again.
		_, err = w.c.SetProjectKeepVersions(w.ctx, w.f.projectID, nil)
		require.NoError(t, err)
		w.writeVersions(s.ID, 4)
		assert.Equal(t, []int{5, 6, 7, 8, 9}, w.versionNumbers(s.ID))

		var n int64
		require.NoError(t, w.db.Model(&models.AuditEvent{}).Where("event_type = ?", EventProjectKeepVersionsChanged).Count(&n).Error)
		assert.Equal(t, int64(2), n, "setting and clearing the limit are both audited")
	})
}

func TestVersionLimit_BelowTwoIsRefused(t *testing.T) {
	smaBackends(t, func(t *testing.T, w *smaWorld) {
		for _, keep := range []int{-1, 0, 1} {
			err := w.c.SetDefaultKeepVersions(intPtr(keep))
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrValidation)

			_, err = w.c.SetProjectKeepVersions(w.ctx, w.f.projectID, intPtr(keep))
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrValidation)
			assert.Contains(t, err.Error(), "must be at least 2")
		}
		var p models.Project
		require.NoError(t, w.db.First(&p, w.f.projectID).Error)
		assert.Nil(t, p.KeepVersions, "a refused value is not stored")

		s := w.secret("vl-refused")
		w.writeVersions(s.ID, 3)
		assert.Len(t, w.versionNumbers(s.ID), 4, "a refused default leaves every version kept")
	})
}

// A failed prune or a failed audit write stores no version and removes nothing:
// the prune runs in the write's own transaction.
func TestVersionLimit_FaultLeavesTheSecretAsItWas(t *testing.T) {
	smaBackends(t, func(t *testing.T, w *smaWorld) {
		require.NoError(t, w.c.SetDefaultKeepVersions(intPtr(2)))
		s := w.secret("vl-fault")
		w.writeVersions(s.ID, 1)
		for _, spec := range []*faultstorage.FaultSpec{
			{Method: "PruneSecretVersions", NthCall: 1, Kind: faultstorage.KindEffectThenError, Err: errors.New("injected prune failure")},
			{Method: "LogAuditEventWithAccessLog", NthCall: 1, Kind: faultstorage.KindEffectThenError, Err: errors.New("injected audit failure")},
		} {
			before := w.state(s.ID, s.Name)
			w.fs.Arm(spec)
			_, err := w.c.RotateSecret(w.ctx, s.ID, []byte("rotated"), w.f.adminID, "admin")
			fired := w.fs.Fired()
			w.fs.Arm(nil)
			require.True(t, fired, "%s: the fault never fired", spec.Method)
			require.Error(t, err, spec.Method)
			assert.Equal(t, before, w.state(s.ID, s.Name), "%s: nothing may remain", spec.Method)
			assert.Equal(t, []int{1, 2}, w.versionNumbers(s.ID))
		}
	})
}

// Core's production code does not import internal/config, so the lower bound is
// declared in both; this keeps them equal.
func TestMinKeepVersions_ConfigMatchesCore(t *testing.T) {
	assert.Equal(t, config.MinKeepVersions, MinKeepVersions)
}
