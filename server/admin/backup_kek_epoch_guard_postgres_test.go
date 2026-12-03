package admin

// refuseBackupKEKBehindDatabase (#4992) on its own, on PostgreSQL. Gated on
// KEYORIX_TEST_PG_DSN. The SQLite walk through the real command is
// backup_kek_epoch_guard_test.go.

import (
	"database/sql"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestBackup_RefusesStaleKEKKeyDir_Postgres(t *testing.T) {
	const own = "kep-own"
	cases := []struct {
		name        string
		epoch, next string // "" = no row
		refused     bool
	}{
		{"epoch is this KEK", own, "", false},
		{"no epoch seeded yet", "", "", false},
		{"a change to this KEK committed its key files, not its epoch", "kep-before", own, false},
		{"KEK changed with another key directory", "kep-rotated-elsewhere", "", true},
		{"KEK changed elsewhere, another change prepared", "kep-rotated-elsewhere", "kep-third", true},
	}
	db := pgAdminRawOpen(t, pgAdminIsolatedDatabaseDSN(t, pgAdminTestDSN(t)))
	require.NoError(t, db.AutoMigrate(&models.SystemMetadata{}))
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			require.NoError(t, db.Where("1 = 1").Delete(&models.SystemMetadata{}).Error)
			if c.epoch != "" {
				require.NoError(t, db.Create(&models.SystemMetadata{Key: encryption.KEKEpochMetadataKey, Value: c.epoch}).Error)
			}
			if c.next != "" {
				require.NoError(t, db.Create(&models.SystemMetadata{Key: "kek.epoch.next", Value: c.next}).Error)
			}
			// Through a REPEATABLE READ snapshot, as `admin backup` reads it.
			tx := db.Begin(&sql.TxOptions{Isolation: sql.LevelRepeatableRead})
			require.NoError(t, tx.Error)
			defer tx.Rollback()
			err := refuseBackupKEKBehindDatabase(tx, own)
			if !c.refused {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, encryption.ErrKEKEpochMismatch)
			require.ErrorContains(t, err, "no archive was written and no key file was changed")
			require.ErrorContains(t, err, "copy the current key files")
		})
	}
}
