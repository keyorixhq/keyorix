// restore_historical_id_floor_parents_test.go: the restore id floor for every
// parent a purge keeps historical references to (REVIEW-6076 MEDIUM-1).
package admin

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/backupfmt"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestRaiseHistoricalIDFloors_EveryParent checks the floor for each parent of
// backupfmt.HistoricalReferences plus the PAT scope columns, on a migrated
// schema with no parent rows (the clean-host restore case), and that a parent
// whose rows already sit above the floor keeps its higher counter. SQLite
// always; PostgreSQL when KEYORIX_TEST_PG_DSN is set.
func TestRaiseHistoricalIDFloors_EveryParent(t *testing.T) {
	backends := []struct {
		name  string
		open  func(t *testing.T) *gorm.DB
		raise func(tx *gorm.DB) error
		next  func(t *testing.T, db *gorm.DB, table string) int64
	}{
		{"sqlite", func(t *testing.T) *gorm.DB {
			cfg := &config.Config{}
			cfg.Storage.Type = "local"
			cfg.Storage.Database.Path = filepath.Join(t.TempDir(), "floors.db")
			st, err := storage.NewStorageFactory().CreateStorage(cfg)
			require.NoError(t, err)
			closeStorage(st)
			db, err := storage.OpenGormDB(cfg)
			require.NoError(t, err)
			t.Cleanup(func() { closeGormDB(db) })
			return db
		}, raiseSQLiteHistoricalIDFloors, func(t *testing.T, db *gorm.DB, table string) int64 {
			var seq int64
			require.NoError(t, db.Raw("SELECT COALESCE(MAX(seq), 0) FROM sqlite_sequence WHERE name = ?", table).Row().Scan(&seq))
			return seq + 1
		}},
		{"postgres", func(t *testing.T) *gorm.DB {
			db := pgAdminRawOpen(t, pgAdminIsolatedDatabaseDSN(t, pgAdminTestDSN(t)))
			require.NoError(t, db.AutoMigrate(storage.AllModels()...))
			return db
		}, raisePostgresHistoricalIDFloors, func(t *testing.T, db *gorm.DB, table string) int64 {
			var next int64
			require.NoError(t, db.Raw("SELECT nextval(pg_get_serial_sequence(?, 'id'))", table).Row().Scan(&next))
			return next
		}},
	}
	for _, be := range backends {
		t.Run(be.name, func(t *testing.T) {
			db := be.open(t)
			uid, pid, sid, vid := uint(50), uint(40), uint(30), uint(70)
			require.NoError(t, db.Create(&models.AuditEvent{EventType: "secret.read", UserID: &uid, ProjectID: &pid, SecretNodeID: &sid}).Error)
			require.NoError(t, db.Create(&models.SecretAccessLog{SecretNodeID: sid, SecretVersionID: vid, Action: "read", AccessTime: time.Now()}).Error)
			// A PAT scoped to a project and environment above every other reference.
			require.NoError(t, db.Exec("INSERT INTO personal_access_tokens (user_id, name, token_hash, project_scope, environment_scope) VALUES (?, ?, ?, ?, ?)",
				1, "scoped", "hash-1", 60, 80).Error)
			// users already holds a row above its floor: the counter must not move back.
			require.NoError(t, db.Exec("INSERT INTO users (id, username, username_folded, email, is_active) VALUES (?, ?, ?, ?, ?)",
				90, "kept", "kept", "kept@example.test", true).Error)
			if be.name == "postgres" {
				require.NoError(t, resyncPostgresSequences(db))
			}

			require.NoError(t, db.Transaction(be.raise))
			require.NoError(t, db.Transaction(be.raise), "a second run changes nothing and does not fail")

			want := map[string]int64{"projects": 61, "environments": 81, "secret_nodes": 31, "secret_versions": 71, "users": 91}
			parents := map[string]bool{"environments": true}
			for _, h := range backupfmt.HistoricalReferences() {
				parents[h.Parent] = true
			}
			require.Len(t, parents, len(want), "a new historical parent needs a row in this test")
			for table, w := range want {
				require.Equal(t, w, be.next(t, db, table), "%s: next id", table)
			}
		})
	}
}
