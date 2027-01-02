package store

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/testutil/pgdsn"
)

// INFOSEC-VERSION-RETENTION-1: PruneSecretVersions keeps exactly the newest keep
// versions of one secret, takes their version comments with them, and touches no
// other secret. SQLite always; PostgreSQL with KEYORIX_TEST_PG_DSN.

func pruneVersionModels() []any {
	return append([]any{&models.Project{}, &models.SecretNode{}, &models.SecretVersion{}, &models.SecretAccessLog{}},
		secretPurgeCascadeModels()...)
}

func newPruneVersionsPGDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := os.Getenv("KEYORIX_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("KEYORIX_TEST_PG_DSN not set — PostgreSQL-only test")
	}
	schema := "prune_secret_versions_test"
	admin, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, admin.Exec("DROP SCHEMA IF EXISTS "+schema+" CASCADE").Error)
	require.NoError(t, admin.Exec("CREATE SCHEMA "+schema).Error)
	t.Cleanup(func() {
		_ = admin.Exec("DROP SCHEMA IF EXISTS " + schema + " CASCADE").Error
		if sqlDB, e := admin.DB(); e == nil {
			_ = sqlDB.Close()
		}
	})
	db, err := gorm.Open(postgres.Open(pgdsn.PGSearchPathDSN(dsn, schema)), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(pruneVersionModels()...))
	t.Cleanup(func() {
		if sqlDB, e := db.DB(); e == nil {
			_ = sqlDB.Close()
		}
	})
	return db
}

func newPruneVersionsSQLiteDB(t *testing.T) *gorm.DB {
	t.Helper()
	db := newSecretRefsPurgeDB(t)
	require.NoError(t, db.AutoMigrate(pruneVersionModels()...))
	return db
}

// seedVersions creates secret name with versions 1..n, one comment on each.
func seedVersions(t *testing.T, db *gorm.DB, name string, n int) *models.SecretNode {
	t.Helper()
	s := &models.SecretNode{Name: name, Type: "password", ProjectID: 1, EnvironmentID: 1}
	require.NoError(t, db.Create(s).Error)
	for i := 1; i <= n; i++ {
		v := &models.SecretVersion{SecretNodeID: s.ID, VersionNumber: i, EncryptedValue: []byte{byte(i)}, EncryptionMetadata: []byte("{}")}
		require.NoError(t, db.Create(v).Error)
		require.NoError(t, db.Create(&models.SecretVersionComment{VersionID: v.ID, SecretID: s.ID, UserID: 1, Comment: "c"}).Error)
	}
	return s
}

func versionNumbers(t *testing.T, db *gorm.DB, secretID uint) []int {
	t.Helper()
	var out []int
	require.NoError(t, db.Model(&models.SecretVersion{}).Where("secret_node_id = ?", secretID).
		Order("version_number").Pluck("version_number", &out).Error)
	return out
}

func commentCount(t *testing.T, db *gorm.DB, secretID uint) int64 {
	t.Helper()
	var n int64
	require.NoError(t, db.Model(&models.SecretVersionComment{}).Unscoped().Where("secret_id = ?", secretID).Count(&n).Error)
	return n
}

func TestPruneSecretVersions(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) { runPruneSecretVersions(t, newPruneVersionsSQLiteDB(t)) })
	t.Run("postgres", func(t *testing.T) { runPruneSecretVersions(t, newPruneVersionsPGDB(t)) })
}

func runPruneSecretVersions(t *testing.T, db *gorm.DB) {
	ctx := context.Background()
	ls := NewLocalStorage(db)

	t.Run("keeps exactly the newest keep, with their comments", func(t *testing.T) {
		s := seedVersions(t, db, "prune-a", 5)
		other := seedVersions(t, db, "prune-a-other", 5)

		removed, oldestKept, err := ls.PruneSecretVersions(ctx, s.ID, 2)
		require.NoError(t, err)
		assert.Equal(t, int64(3), removed)
		assert.Equal(t, 4, oldestKept)
		assert.Equal(t, []int{4, 5}, versionNumbers(t, db, s.ID))
		assert.Equal(t, int64(2), commentCount(t, db, s.ID), "comments of removed versions go with them")

		assert.Equal(t, []int{1, 2, 3, 4, 5}, versionNumbers(t, db, other.ID), "another secret keeps every version")
		assert.Equal(t, int64(5), commentCount(t, db, other.ID))
	})

	t.Run("keep 1 leaves only the current version", func(t *testing.T) {
		s := seedVersions(t, db, "prune-b", 4)
		removed, oldestKept, err := ls.PruneSecretVersions(ctx, s.ID, 1)
		require.NoError(t, err)
		assert.Equal(t, int64(3), removed)
		assert.Equal(t, 4, oldestKept, "with keep 1 the version kept is the current one")
		assert.Equal(t, []int{4}, versionNumbers(t, db, s.ID))
	})

	t.Run("gaps in version numbers: the newest by number stay", func(t *testing.T) {
		s := seedVersions(t, db, "prune-gap", 0)
		for _, n := range []int{1, 3, 7, 8} {
			require.NoError(t, db.Create(&models.SecretVersion{SecretNodeID: s.ID, VersionNumber: n, EncryptedValue: []byte{1}, EncryptionMetadata: []byte("{}")}).Error)
		}
		removed, oldestKept, err := ls.PruneSecretVersions(ctx, s.ID, 3)
		require.NoError(t, err)
		assert.Equal(t, int64(1), removed)
		assert.Equal(t, 3, oldestKept)
		assert.Equal(t, []int{3, 7, 8}, versionNumbers(t, db, s.ID))
	})

	t.Run("keep or fewer versions is a no-op", func(t *testing.T) {
		s := seedVersions(t, db, "prune-c", 3)
		for _, keep := range []int{3, 10} {
			removed, oldestKept, err := ls.PruneSecretVersions(ctx, s.ID, keep)
			require.NoError(t, err)
			assert.Zero(t, removed)
			assert.Equal(t, 1, oldestKept, "keep %d: the oldest version there is stays", keep)
		}
		assert.Equal(t, []int{1, 2, 3}, versionNumbers(t, db, s.ID))

		empty := seedVersions(t, db, "prune-none", 0)
		removed, oldestKept, err := ls.PruneSecretVersions(ctx, empty.ID, 1)
		require.NoError(t, err)
		assert.Zero(t, removed)
		assert.Zero(t, oldestKept, "a secret without versions keeps none")
	})

	t.Run("keep below 1 is refused and removes nothing", func(t *testing.T) {
		s := seedVersions(t, db, "prune-d", 3)
		for _, keep := range []int{0, -1} {
			_, _, err := ls.PruneSecretVersions(ctx, s.ID, keep)
			require.Error(t, err)
		}
		assert.Equal(t, []int{1, 2, 3}, versionNumbers(t, db, s.ID))
	})

	t.Run("project keep_versions round-trips and a deleted project is not matched", func(t *testing.T) {
		p := &models.Project{Name: "prune-proj"}
		require.NoError(t, db.Create(p).Error)
		three := 3
		matched, err := ls.UpdateProjectKeepVersions(ctx, p.ID, &three, time.Now())
		require.NoError(t, err)
		assert.True(t, matched)
		got, err := ls.GetProject(ctx, p.ID)
		require.NoError(t, err)
		require.NotNil(t, got.KeepVersions)
		assert.Equal(t, 3, *got.KeepVersions)

		matched, err = ls.UpdateProjectKeepVersions(ctx, p.ID, nil, time.Now())
		require.NoError(t, err)
		assert.True(t, matched)
		got, err = ls.GetProject(ctx, p.ID)
		require.NoError(t, err)
		assert.Nil(t, got.KeepVersions)

		require.NoError(t, db.Delete(p).Error)
		matched, err = ls.UpdateProjectKeepVersions(ctx, p.ID, &three, time.Now())
		require.NoError(t, err)
		assert.False(t, matched)
	})
}
