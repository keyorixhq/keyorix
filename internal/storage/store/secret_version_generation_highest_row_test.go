// secret_version_generation_highest_row_test.go — the versions generation's
// columns are the highest version_number row's on both dialects
// (versionsGenerationSQL, PERF-READPATH-VERSIONS-1).
package store

import (
	"context"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/require"
)

// The generation's columns all come from the row with the highest
// version_number, not the last inserted or highest id. SQLite's form relies on
// its bare-column rule for that (versionsGenerationSQLiteSQL), so the rows here
// are written out of version order and each carries its own read_count and
// cache_epoch.
func TestVersionsGeneration_ColumnsComeFromHighestVersionNumber(t *testing.T) {
	versionGenBackends(t, func(t *testing.T, ls *LocalStorage) {
		ctx := context.Background()
		id := newVersionGenSecret(t, ls)
		rows := map[int]*models.SecretVersion{}
		for _, ver := range []int{3, 1, 2} {
			v, err := ls.CreateSecretVersion(ctx, &models.SecretVersion{SecretNodeID: id, VersionNumber: ver, EncryptedValue: []byte{byte(ver)}, CreatedAt: time.Now()})
			require.NoError(t, err)
			require.NoError(t, ls.db.Exec("UPDATE secret_versions SET read_count = ?, cache_epoch = ? WHERE id = ?", 10*ver, 100*ver, v.ID).Error)
			rows[ver] = v
		}
		require.Greater(t, rows[2].ID, rows[3].ID, "fixture: the highest version must not be the highest id")
		want := versionsGeneration{latestID: int64(rows[3].ID), versionNumber: 3, readCount: 30, cacheEpoch: 300}
		g, err := liveVersionsGeneration(ctx, ls.db, id)
		require.NoError(t, err)
		require.Equal(t, want, g)
		_, g2, err := readScheduleAndVersionsGeneration(ctx, ls.db, id)
		require.NoError(t, err)
		require.Equal(t, want, g2)
	})
}
