package core

// secret_version_purge_race_test.go — #6468: PurgeOldSecretVersions must report (HTTP
// current_version and the secret.old_versions_purged row) the version the prune really
// kept. On PostgreSQL (READ COMMITTED) a rotation committed by another connection
// between the purge's read and the prune's own statement makes the prune keep a newer
// version than the one read first. SQLite serialises writers (BEGIN IMMEDIATE) and
// cannot hit it, so there the same purge runs without the injected rotation.

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/core/storage/storagetest"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestPurgeOldSecretVersions_ReportsTheVersionThePruneKept(t *testing.T) {
	smaBackends(t, func(t *testing.T, w *smaWorld) {
		s := w.secret("purge-old-race")
		w.writeVersions(s.ID, 1) // versions 1 and 2
		inject := w.db.Dialector.Name() == "postgres"

		fired := false
		hooked := storagetest.Hooked(w.fs, &storagetest.StoreHooks{
			WrapTx: true,
			GetLatestSecretVersion: func(next storage.Storage, ctx context.Context, id uint) (*models.SecretVersion, error) {
				v, err := next.GetLatestSecretVersion(ctx, id)
				if inject && !fired {
					fired = true
					// Another replica rotates and commits on its own connection while
					// the purge transaction is open.
					_, rerr := w.c.RotateSecret(w.ctx, id, []byte("rotated-mid-purge"), w.f.adminID, "admin")
					require.NoError(t, rerr)
				}
				return v, err
			},
		})

		wantRemoved, wantCurrent := int64(1), 2
		if inject {
			wantRemoved, wantCurrent = 2, 3
		}
		removed, current, err := NewKeyorixCore(hooked).PurgeOldSecretVersions(w.ctx, s.ID, w.f.adminID, "admin")
		require.NoError(t, err)
		require.Equal(t, inject, fired, "the rotation is injected on PostgreSQL only")

		assert.Equal(t, []int{wantCurrent}, w.versionNumbers(s.ID), "exactly the newest version is left")
		assert.Equal(t, wantRemoved, removed)
		assert.Equal(t, wantCurrent, current, "the reported current version is the one that survived")

		var row models.AuditEvent
		require.NoError(t, w.db.Where("event_type = ? AND secret_node_id = ?", EventSecretOldVersionsPurged, s.ID).First(&row).Error)
		assert.Contains(t, row.Description, fmt.Sprintf("removed %d old version(s)", wantRemoved))
		assert.Contains(t, row.Description, fmt.Sprintf("version %d is kept", wantCurrent))
	})
}
