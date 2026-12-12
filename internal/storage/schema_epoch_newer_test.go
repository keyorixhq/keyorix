package storage

import (
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// TestRefuseSchemaNewerThanBinary covers F1 of the keys audit: `admin backup`
// copies the tables this binary knows, so a database a newer binary migrated
// is refused, even when the ADR-101 floor would let this binary serve it.
func TestRefuseSchemaNewerThanBinary(t *testing.T) {
	testRefuseSchemaNewerThanBinary(t, func(t *testing.T) *gorm.DB {
		t.Helper()
		db, err := gorm.Open(sqlite.Open(sqliteDSN(filepath.Join(t.TempDir(), "k.db"))), gormConfig())
		require.NoError(t, err)
		return db
	})
}

// TestRefuseSchemaNewerThanBinary_Postgres is the same gate on PostgreSQL,
// where the system_metadata probe is dialect-specific. Gated on
// KEYORIX_TEST_PG_DSN.
func TestRefuseSchemaNewerThanBinary_Postgres(t *testing.T) {
	base := pgTestDSN(t)
	testRefuseSchemaNewerThanBinary(t, func(t *testing.T) *gorm.DB {
		t.Helper()
		db, err := gorm.Open(postgres.Open(pgIsolatedDatabaseDSN(t, base)), gormConfig())
		require.NoError(t, err)
		sqlDB, err := db.DB()
		require.NoError(t, err)
		t.Cleanup(func() { _ = sqlDB.Close() })
		return db
	})
}

// testRefuseSchemaNewerThanBinary runs the cases on empty databases from open.
func testRefuseSchemaNewerThanBinary(t *testing.T, open func(t *testing.T) *gorm.DB) {
	require.NoError(t, i18n.InitializeForTesting())
	defer i18n.ResetForTesting()

	setEpoch := func(t *testing.T, db *gorm.DB, value string) {
		t.Helper()
		require.NoError(t, db.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "key"}},
			DoUpdates: clause.AssignmentColumns([]string{"value", "updated_at"}),
		}).Create(&models.SystemMetadata{Key: schemaEpochMetadataKey, Value: value, UpdatedAt: time.Now().UTC()}).Error)
	}
	migrated := func(t *testing.T) *gorm.DB {
		t.Helper()
		db := open(t)
		require.NoError(t, (&DefaultStorageFactory{}).migrateDatabase(db))
		return db
	}

	t.Run("fresh database, no tables", func(t *testing.T) {
		require.NoError(t, RefuseSchemaNewerThanBinary(open(t), "admin backup"))
	})
	t.Run("migrated by this binary", func(t *testing.T) {
		require.NoError(t, RefuseSchemaNewerThanBinary(migrated(t), "admin backup"))
	})
	t.Run("older epoch", func(t *testing.T) {
		db := migrated(t)
		setEpoch(t, db, strconv.Itoa(currentSchemaEpoch-1))
		require.NoError(t, RefuseSchemaNewerThanBinary(db, "admin backup"))
	})
	t.Run("newer epoch, the floor admits this binary", func(t *testing.T) {
		db := migrated(t)
		setEpoch(t, db, strconv.Itoa(currentSchemaEpoch+1))
		// The serve gate (ADR-101) accepts this database: the floor it records
		// is this binary's epoch. The copy gate must not.
		require.NoError(t, checkSchemaEpoch(db), "premise: the floor lets this binary serve the newer schema")
		err := RefuseSchemaNewerThanBinary(db, "admin backup")
		require.Error(t, err)
		require.Contains(t, err.Error(), "admin backup refused")
		require.Contains(t, err.Error(), "schema epoch "+strconv.Itoa(currentSchemaEpoch+1))
		require.Contains(t, err.Error(), "this binary's "+strconv.Itoa(currentSchemaEpoch))
	})
	t.Run("corrupt epoch fails closed", func(t *testing.T) {
		db := migrated(t)
		setEpoch(t, db, "twelve")
		err := RefuseSchemaNewerThanBinary(db, "admin backup")
		require.Error(t, err)
		require.Contains(t, err.Error(), "not a valid integer")
	})
}
