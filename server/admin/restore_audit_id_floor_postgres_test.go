package admin

// RESTORE-FLOOR-TAILS-1 (#5292, Postgres half): the edges of the PostgreSQL
// audit id floor. restoredAuditIDFloor reads the restored retention anchor and
// raisePostgresAuditIDFloor moves the audit_events id sequence to its RowID-1,
// so the next audit row takes exactly the anchor's RowID. The end-to-end
// restore is TestAdminRestore_EmptiedAuditTableWithAnchor_FloorsSequence_Postgres;
// this pins the boundary, the never-backwards rule and the fail-closed case
// on a real server. Skipped without KEYORIX_TEST_PG_DSN.

import (
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestRaisePostgresAuditIDFloor_AnchorRowIDIsTheNextID(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	// newDB is a fresh database with a serial audit_events table, rows
	// already loaded with explicit ids up to lastLoaded and the sequence
	// resynced to them (as resyncPostgresSequences leaves it), and a
	// system_metadata table holding anchor ("" = none).
	newDB := func(t *testing.T, lastLoaded int64, anchor string) *gorm.DB {
		t.Helper()
		db := pgAdminRawOpen(t, pgAdminIsolatedDatabaseDSN(t, pgAdminTestDSN(t)))
		require.NoError(t, db.Exec("CREATE TABLE audit_events (id BIGSERIAL PRIMARY KEY, note TEXT)").Error)
		require.NoError(t, db.Exec("CREATE TABLE system_metadata (key TEXT PRIMARY KEY, value TEXT)").Error)
		if lastLoaded > 0 {
			require.NoError(t, db.Exec("INSERT INTO audit_events (id, note) VALUES (?, 'restored')", lastLoaded).Error)
			require.NoError(t, db.Exec("SELECT setval(pg_get_serial_sequence('audit_events', 'id'), ?, true)", lastLoaded).Error)
		}
		if anchor != "" {
			require.NoError(t, db.Exec("INSERT INTO system_metadata (key, value) VALUES (?, ?)", auditRetentionAnchorMetadataKey, anchor).Error)
		}
		return db
	}
	floorThenInsert := func(t *testing.T, db *gorm.DB, override int64) int64 {
		t.Helper()
		var next int64
		require.NoError(t, db.Transaction(func(tx *gorm.DB) error {
			floor, err := restoredAuditIDFloor(tx, override, key)
			if err != nil {
				return err
			}
			if err := raisePostgresAuditIDFloor(tx, floor); err != nil {
				return err
			}
			return tx.Raw("INSERT INTO audit_events (note) VALUES ('after restore') RETURNING id").Row().Scan(&next)
		}))
		return next
	}

	t.Run("emptied table: the next id is the anchor's RowID", func(t *testing.T) {
		db := newDB(t, 0, signedV2Anchor(10, key))
		require.Equal(t, int64(10), floorThenInsert(t, db, 0))
	})
	t.Run("rows above the anchor: the id never moves backwards", func(t *testing.T) {
		db := newDB(t, 50, signedV2Anchor(10, key))
		require.Equal(t, int64(51), floorThenInsert(t, db, 0))
	})
	t.Run("rollback override above the anchor wins", func(t *testing.T) {
		db := newDB(t, 0, signedV2Anchor(10, key))
		require.Equal(t, int64(41), floorThenInsert(t, db, 40))
	})
	t.Run("anchor signed with another key moves nothing", func(t *testing.T) {
		db := newDB(t, 0, signedV2Anchor(10, []byte("fedcba9876543210fedcba9876543210")))
		require.Equal(t, int64(1), floorThenInsert(t, db, 0))
	})
	t.Run("no id sequence: refused, nothing loaded", func(t *testing.T) {
		db := pgAdminRawOpen(t, pgAdminIsolatedDatabaseDSN(t, pgAdminTestDSN(t)))
		require.NoError(t, db.Exec("CREATE TABLE audit_events (id BIGINT PRIMARY KEY, note TEXT)").Error)
		err := db.Transaction(func(tx *gorm.DB) error { return raisePostgresAuditIDFloor(tx, 9) })
		require.ErrorContains(t, err, "has no id sequence")
	})
}
