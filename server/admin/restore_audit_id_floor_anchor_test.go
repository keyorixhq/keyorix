// restore_audit_id_floor_anchor_test.go: the edges of restoredAuditIDFloor
// (#5292). Only a retention anchor signed with the archive's checkpoint key
// moves the restored audit id; everything else leaves the rollback
// override's floor as it was.
package admin

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
)

func v2AnchorValue(rowID uint64, sig string) string {
	return strings.Join([]string{"v2", fmt.Sprint(rowID), "", "", "3", "kv1", sig}, "\x1f")
}

func signedV2Anchor(rowID uint64, key []byte) string {
	return v2AnchorValue(rowID, auditverify.SignRetentionAnchorV2(rowID, "", "", 3, "kv1", key))
}

func TestRestoredAuditIDFloor_OnlyASignedAnchorMovesTheID(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	other := []byte("fedcba9876543210fedcba9876543210")
	cases := []struct {
		name     string
		anchor   string // "" = no anchor row
		key      []byte
		override int64
		want     int64
	}{
		{"no anchor row", "", key, 0, 0},
		{"no anchor row keeps the override floor", "", key, 41, 41},
		{"signed anchor", signedV2Anchor(10, key), key, 0, 9},
		{"override floor above the anchor wins", signedV2Anchor(10, key), key, 50, 50},
		{"anchor above the override floor wins", signedV2Anchor(100, key), key, 50, 99},
		{"signed anchor at #1 is no floor", signedV2Anchor(1, key), key, 0, 0},
		{"anchor signed with another key is ignored", signedV2Anchor(10, other), key, 7, 7},
		{"unsigned anchor is ignored", v2AnchorValue(10, "00"), key, 0, 0},
		{"no checkpoint key: anchor ignored", signedV2Anchor(10, key), nil, 0, 0},
		{"near the top of the id space, forged", v2AnchorValue(1<<63-1, "00"), key, 0, 0},
		{"above MaxInt64 is ignored even signed", signedV2Anchor(1<<63, key), key, 0, 0},
		{"malformed value is ignored", "v2\x1fnot-a-number", key, 5, 5},
	}
	// The same table runs on both backends (PG-PROOF-PILOT-1): the anchor
	// read is raw SQL, and the restore reads it from whichever database holds
	// the archive. The Postgres half is skipped without KEYORIX_TEST_PG_DSN.
	backends := []struct {
		name string
		open func(t *testing.T) *gorm.DB
	}{
		{"sqlite", func(t *testing.T) *gorm.DB {
			db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "floor.db")), &gorm.Config{})
			require.NoError(t, err)
			t.Cleanup(func() { closeGormDB(db) })
			return db
		}},
		{"postgres", func(t *testing.T) *gorm.DB {
			return pgAdminRawOpen(t, pgAdminIsolatedDatabaseDSN(t, pgAdminTestDSN(t)))
		}},
	}
	for _, be := range backends {
		t.Run(be.name, func(t *testing.T) {
			db := be.open(t)
			require.NoError(t, db.Exec("CREATE TABLE system_metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)").Error)
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					require.NoError(t, db.Exec("DELETE FROM system_metadata").Error)
					if tc.anchor != "" {
						require.NoError(t, db.Exec("INSERT INTO system_metadata (key, value) VALUES (?, ?)", auditRetentionAnchorMetadataKey, tc.anchor).Error)
					}
					got, err := restoredAuditIDFloor(db, tc.override, tc.key)
					require.NoError(t, err)
					require.Equal(t, tc.want, got)
				})
			}
		})
	}
}
