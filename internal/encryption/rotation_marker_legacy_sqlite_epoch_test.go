package encryption

// rotation_marker_legacy_sqlite_epoch_test.go (KEY-LOCK-TAILS-1 item 3): an
// older release's DEK rotation crashed after its sweep commit on SQLite, and
// the pending DEK it staged is no longer dek.key.pending: it was moved aside
// to dek.key.unbound-pending-<UTC>, as main did from df990d00f until
// 9c9e1b9be let the KEK promote that release's own pending DEK. The rows are
// under the moved-aside DEK, dek.key still holds the old one. The start must
// refuse on the DEK epoch, as on PostgreSQL, also when the database has no
// epoch row (an older release wrote none on SQLite), and the refusal must
// name the moved-aside file.

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestDEKEpoch_SQLiteRefusesAMovedAsideLegacyRotation(t *testing.T) {
	for _, tc := range []struct {
		name string
		// noEpoch: the database was last served by a release from before
		// SQLITE-DEK-EPOCH-1, which wrote no dek.epoch row on SQLite.
		noEpoch bool
	}{
		{"epoch recorded by the rotation", false},
		{"no epoch row (older release)", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			db := newTestDB(t)

			seed := newPasswordService(t, dir, staleMarkerPass)
			node := &models.SecretNode{ProjectID: 1, Name: "seed", IsSecret: true}
			if err := db.Create(node).Error; err != nil {
				t.Fatal(err)
			}
			enc, meta, err := seed.EncryptSecretWithAAD([]byte("swept row"), SecretAAD(node.ID, 1, 1))
			if err != nil {
				t.Fatal(err)
			}
			if err := db.Create(&models.SecretVersion{SecretNodeID: node.ID, VersionNumber: 1, EncryptedValue: enc, EncryptionMetadata: models.JSON(meta)}).Error; err != nil {
				t.Fatal(err)
			}
			seed.Shutdown()

			legacyCrashedRotation(t, dir, db)
			if tc.noEpoch {
				if err := db.Where("key = ?", dekEpochKey).Delete(&models.SystemMetadata{}).Error; err != nil {
					t.Fatal(err)
				}
			}
			dekFile := filepath.Join(dir, "keys", "dek.key")
			aside := dekFile + legacyAsideInfix + "20261213T000000Z"
			if err := os.Rename(dekFile+".pending", aside); err != nil {
				t.Fatal(err)
			}

			s := NewService(passwordEncConfig(), dir)
			defer s.Shutdown()
			if err := s.AcquireExclusiveKeyLock(); err != nil {
				t.Fatal(err)
			}
			if err := s.ReconcileKeySet(); err != nil {
				t.Fatalf("reconcile: %v", err)
			}
			if err := s.RecoverInterruptedRotation(db); err != nil {
				t.Fatalf("recover: %v", err)
			}
			if err := s.Initialize(staleMarkerPass); err != nil {
				t.Fatalf("initialize: %v", err)
			}
			err = s.StartDEKEpochGuard(db, nil)
			if !errors.Is(err, ErrDEKEpochMismatch) {
				t.Fatalf("SQLite started under the old DEK while its rows are under the moved-aside one: got %v, want ErrDEKEpochMismatch", err)
			}
			if !strings.Contains(err.Error(), aside) {
				t.Errorf("the refusal does not name the moved-aside DEK %s the operator installs:\n%v", aside, err)
			}
		})
	}
}
