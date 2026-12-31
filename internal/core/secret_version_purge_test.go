package core

// secret_version_purge_test.go — INFOSEC-VERSION-RETENTION-1: PurgeOldSecretVersions,
// on SQLite and on PostgreSQL (set KEYORIX_TEST_PG_DSN; the Postgres leg skips without
// it). Helpers are in secret_version_retention_test.go.

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestPurgeOldSecretVersions_KeepsOnlyTheCurrentVersion(t *testing.T) {
	smaBackends(t, func(t *testing.T, w *smaWorld) {
		s := w.secret("purge-old")
		other := w.secret("purge-old-other")
		w.writeVersions(s.ID, 4)
		w.writeVersions(other.ID, 2)

		removed, current, err := w.c.PurgeOldSecretVersions(w.ctx, s.ID, w.f.adminID, "admin")
		require.NoError(t, err)
		assert.Equal(t, int64(4), removed)
		assert.Equal(t, 5, current)
		assert.Equal(t, []int{5}, w.versionNumbers(s.ID))
		assert.Equal(t, []int{1, 2, 3}, w.versionNumbers(other.ID), "another secret keeps its versions")

		latest, err := w.c.storage.GetLatestSecretVersion(w.ctx, s.ID)
		require.NoError(t, err)
		assert.Equal(t, 5, latest.VersionNumber, "the current version and its value stay")

		var row models.AuditEvent
		require.NoError(t, w.db.Where("event_type = ? AND secret_node_id = ?", EventSecretOldVersionsPurged, s.ID).First(&row).Error)
		assert.Contains(t, row.Description, "removed 4 old version(s)")
		assert.Contains(t, row.Description, "version 5 is kept")

		// Again: nothing to remove, still audited with the count 0.
		removed, current, err = w.c.PurgeOldSecretVersions(w.ctx, s.ID, w.f.adminID, "admin")
		require.NoError(t, err)
		assert.Zero(t, removed)
		assert.Equal(t, 5, current)
		assert.Equal(t, int64(2), w.auditRows(EventSecretOldVersionsPurged, s.ID))
	})
}

func TestPurgeOldSecretVersions_NeedsRotatePermission(t *testing.T) {
	smaBackends(t, func(t *testing.T, w *smaWorld) {
		s := w.secret("purge-old-perm")
		w.writeVersions(s.ID, 2)
		reader := w.f.user("purge-reader", "viewer")
		before := w.state(s.ID, s.Name)

		_, _, err := w.c.PurgeOldSecretVersions(w.ctx, s.ID, reader.ID, reader.Username)
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrPermissionDenied)
		assert.Equal(t, before, w.state(s.ID, s.Name), "a refused purge removes nothing")
	})
}

func TestPurgeOldSecretVersions_AuditFailureRemovesNothing(t *testing.T) {
	smaBackends(t, func(t *testing.T, w *smaWorld) {
		s := w.secret("purge-old-audit")
		w.writeVersions(s.ID, 2)
		before := w.state(s.ID, s.Name)
		w.fs.Arm(&faultstorage.FaultSpec{Method: "LogAuditEventWithAccessLog", NthCall: 1, Kind: faultstorage.KindEffectThenError, Err: errors.New("injected audit failure")})
		_, _, err := w.c.PurgeOldSecretVersions(w.ctx, s.ID, w.f.adminID, "admin")
		fired := w.fs.Fired()
		w.fs.Arm(nil)
		require.True(t, fired)
		require.Error(t, err)
		assert.Equal(t, before, w.state(s.ID, s.Name))
	})
}
