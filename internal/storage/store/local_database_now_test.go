package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
)

// TestDatabaseNow: PostgreSQL reports its own clock (ok=true), SQLite reports
// none (ok=false) so the caller keeps the host clock (FABLE-INFOSEC-HA-1 F2).
func TestDatabaseNow(t *testing.T) {
	ctx := context.Background()
	t.Run("sqlite", func(t *testing.T) {
		db := sqlitetest.OpenWithDialector(t, "dbnow_", sqlite.Open, &gorm.Config{})
		_, ok, err := NewLocalStorage(db).DatabaseNow(ctx)
		require.NoError(t, err)
		assert.False(t, ok)
	})
	t.Run("postgres", func(t *testing.T) {
		db := pgOpen(t, pgIsolatedSchemaDSN(t, pgTestDSN(t)))
		now, ok, err := NewLocalStorage(db).DatabaseNow(ctx)
		require.NoError(t, err)
		assert.True(t, ok)
		assert.Equal(t, time.UTC, now.Location())
		assert.WithinDuration(t, time.Now(), now, 5*time.Minute)
	})
}

// TestPurgeDeletedSecretsBefore_HostClockAheadIgnoredOnPostgres: the replica
// that runs the soft-delete purge has a clock 40 days ahead. A secret whose
// stamped purge date is 10 days away, and one with a 30-day retention override
// deleted today, must survive: on PostgreSQL the purge judges them by the
// database's clock. On SQLite the same host clock still decides.
func TestPurgeDeletedSecretsBefore_HostClockAheadIgnoredOnPostgres(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name      string
		open      func(t *testing.T) *gorm.DB
		wantGone  int64
		rationale string
	}{
		{"postgres", func(t *testing.T) *gorm.DB { return pgOpen(t, pgIsolatedSchemaDSN(t, pgTestDSN(t))) },
			0, "the database clock decides; the replica's clock is ignored"},
		{"sqlite", func(t *testing.T) *gorm.DB {
			return sqlitetest.OpenWithDialector(t, "dbnowpurge_", sqlite.Open, &gorm.Config{})
		}, 2, "the database runs on this host, so the host clock decides"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := tc.open(t)
			require.NoError(t, db.AutoMigrate(append([]any{&models.SecretNode{}, &models.SecretVersion{}, &models.SecretDependency{}, &models.SecretACL{}}, secretPurgeCascadeModels()...)...))
			ls := NewLocalStorage(db)
			today := time.Now().UTC()
			orig := hostClock
			t.Cleanup(func() { hostClock = orig })
			hostClock = func() time.Time { return today.AddDate(0, 0, 40) }

			purgeAt := today.AddDate(0, 0, 10)
			require.NoError(t, db.Create(&models.SecretNode{ID: 1, Name: "stamped", PurgeAt: &purgeAt}).Error)
			require.NoError(t, db.Create(&models.SecretNode{ID: 2, Name: "override", RetentionOverrideDays: 30}).Error)
			require.NoError(t, db.Unscoped().Model(&models.SecretNode{}).Where("id IN ?", []uint{1, 2}).
				Update("deleted_at", today).Error)

			n, err := ls.PurgeDeletedSecretsBefore(ctx, today.AddDate(0, 0, -30))
			require.NoError(t, err)
			assert.Equal(t, tc.wantGone, n, tc.rationale)
		})
	}
}
