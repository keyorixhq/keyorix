package encryption

// rotation_marker_legacy_own_rotation_postgres_test.go (REVFIX-5512-1):
// TestDEKRotation_LegacyMarkerOwnCrashedRotationRecovers on real PostgreSQL,
// where the DEK epoch refuses a start on any other DEK than the rows'. Skips
// when KEYORIX_TEST_PG_DSN is unset (pg-gated).

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestDEKRotation_Postgres_LegacyMarkerOwnCrashedRotationRecovers(t *testing.T) {
	db := epochPGDB(t)
	dirA, _, a, b, node := epochReplicas(t, db)
	b.Shutdown()
	for v := 1; v <= 3; v++ {
		if err := epochWrite(t, a, db, node, v); err != nil {
			t.Fatal(err)
		}
	}
	interruptedRotationIn(t, db, dirA, a)
	// An older release's marker: the key version alone.
	if err := db.Model(&models.SystemMetadata{}).Where("key = ?", dekRotationPromotePendingKey).Update("value", "v-interrupted").Error; err != nil {
		t.Fatal(err)
	}
	dekFile := filepath.Join(dirA, "keys", "dek.key")
	pending, err := os.ReadFile(dekFile + ".pending")
	if err != nil {
		t.Fatal(err)
	}

	boot, err := bootLike(t, db, dirA)
	if err != nil {
		t.Fatalf("the start after an older release's crashed rotation is refused: %v", err)
	}
	if got, err := os.ReadFile(dekFile); err != nil || !bytes.Equal(got, pending) {
		t.Fatalf("dek.key is not the crashed rotation's pending DEK (%v)", err)
	}
	if bad := epochUndecryptable(t, boot, db, node); len(bad) != 0 {
		t.Fatalf("versions %v are undecryptable after the start", bad)
	}
	if aside, _ := filepath.Glob(dekFile + legacyAsideInfix + "*"); len(aside) != 0 {
		t.Errorf("the rotation's own pending DEK was moved aside: %v", aside)
	}
	if redoMarkerPresent(t, db) {
		t.Error("the redo marker survived the promotion")
	}
}
