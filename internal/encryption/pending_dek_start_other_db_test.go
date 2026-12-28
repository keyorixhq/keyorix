// pending_dek_start_other_db_test.go — a start against another database never
// deletes the pending DEK of a rotation that committed elsewhere
// (KEYS-ROTATE-FIX-1 item 1, FABLE-INFOSEC-KEYS-1 F1).
package encryption

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
)

const otherDBPass = "other-db-pass"

// startServerKeys runs the encryption steps of a server start in the order
// server/boot_encryption.go runs them: the exclusive key lock, DEK-rotation
// crash recovery against db, Initialize, then the DEK epoch guard. It returns
// the service (shut down by the caller) and the first error.
func startServerKeys(t *testing.T, dir string, db *gorm.DB) (*Service, error) {
	t.Helper()
	svc := NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, dir)
	if err := svc.AcquireExclusiveKeyLock(); err != nil {
		return svc, err
	}
	if err := svc.RecoverInterruptedRotation(db); err != nil {
		return svc, err
	}
	if err := svc.Initialize(otherDBPass); err != nil {
		return svc, err
	}
	return svc, svc.StartDEKEpochGuard(db, nil)
}

// killedAfterSweepCommit rotates the DEK of a fresh key directory over one
// secret version in a fresh database and kills the rotation between its sweep
// commit and the dek.key.pending rename. It returns the key directory, the
// swept database, the row's id and AAD, and the pending file's bytes.
func killedAfterSweepCommit(t *testing.T) (dir string, db *gorm.DB, id uint, aad []byte, pendingBytes []byte) {
	t.Helper()
	svc, dir := newTestService(t, otherDBPass)
	db = newTestDB(t)
	node := seedSecretNode(t, db, 1)
	id = seedSecretVersion(t, db, svc, node, 1, 1, "payload")
	aad = SecretAAD(node, 1, 1)

	rotationCheckpoint = func(label string) {
		if label == "sweep:after-sweep-commit" {
			panic("simulated kill")
		}
	}
	func() {
		defer func() { _ = recover() }()
		_, _ = svc.RotateDEKWithSweep(otherDBPass, db)
	}()
	rotationCheckpoint = nil
	svc.Shutdown()

	pendingBytes, err := os.ReadFile(filepath.Join(dir, "dek.key.pending")) // #nosec G304 -- test temp dir
	if err != nil {
		t.Fatalf("setup: no pending DEK after the simulated kill: %v", err)
	}
	var markers int64
	db.Model(&models.SystemMetadata{}).Where("key = ?", dekRotationPromotePendingKey).Count(&markers)
	if markers != 1 {
		t.Fatalf("setup: redo markers in the swept database = %d, want 1", markers)
	}
	return dir, db, id, aad, pendingBytes
}

// decryptsRow reports the error decrypting row id of db under svc.
func decryptsRow(t *testing.T, svc *Service, db *gorm.DB, id uint, aad []byte) error {
	t.Helper()
	var row models.SecretVersion
	if err := db.First(&row, id).Error; err != nil {
		t.Fatal(err)
	}
	_, err := svc.DecryptSecretWithAAD(row.EncryptedValue, aad)
	return err
}

// TestStart_OtherDatabaseKeepsCommittedRotationPendingDEK: a rotation is
// killed after its sweep commit, so dek.key.pending is the only copy of the
// DEK the rows are under and the redo marker is in that database. The next
// start uses the same key directory with another database (a data volume that
// is not mounted, a wrong DSN). Before the fix that start found no marker and
// deleted the pending file, and every swept row was lost.
func TestStart_OtherDatabaseKeepsCommittedRotationPendingDEK(t *testing.T) {
	// A database with no DEK epoch (freshly migrated, or no schema at all):
	// the start is refused, the pending file stays where it is, and the next
	// start on the right database finishes the rotation.
	noEpoch := map[string]func(t *testing.T) *gorm.DB{
		"empty migrated database": newTestDB,
		// The rows a real boot writes before initializeEncryption (#6101):
		// CreateStorage's migration markers and, with key_dir_lock: database,
		// the lock mode. They are not key material, so they must not make the
		// database count as used. server/pending_dek_wrong_db_boot_test.go
		// runs the same case through the real CreateStorage.
		"migrated database with the boot's metadata rows": func(t *testing.T) *gorm.DB {
			db := newTestDB(t)
			for _, k := range []string{"schema_epoch", "schema_min_compatible_epoch", "service_accounts_purge_v1", config.KeyDirLockModeMetadataKey} {
				if err := db.Create(&models.SystemMetadata{Key: k, Value: "1"}).Error; err != nil {
					t.Fatal(err)
				}
			}
			return db
		},
		"database without schema": func(t *testing.T) *gorm.DB {
			db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Discard})
			if err != nil {
				t.Fatal(err)
			}
			return db
		},
	}
	for name, open := range noEpoch {
		t.Run(name, func(t *testing.T) {
			dir, right, id, aad, pendingBytes := killedAfterSweepCommit(t)

			s1, err := startServerKeys(t, dir, open(t))
			s1.Shutdown()
			if err == nil || !strings.Contains(err.Error(), "dek.key.pending") || !strings.Contains(err.Error(), "no DEK epoch") {
				t.Errorf("start against a database with no DEK epoch while %s holds dek.key.pending: err = %v, want a refusal naming the pending file and the missing DEK epoch", dir, err)
			}
			if got, rerr := os.ReadFile(filepath.Join(dir, "dek.key.pending")); rerr != nil || !bytes.Equal(got, pendingBytes) { // #nosec G304 -- test temp dir
				t.Fatalf("the start against another database removed or changed dek.key.pending (read: %v); it is the only copy of the DEK the swept rows are under", rerr)
			}

			s2, err := startServerKeys(t, dir, right)
			defer s2.Shutdown()
			if err != nil {
				t.Fatalf("start on the right database: %v", err)
			}
			if err := decryptsRow(t, s2, right, id, aad); err != nil {
				t.Fatalf("after the start on the right database the swept row does not decrypt: %v", err)
			}
		})
	}

	// A database another key directory already uses (it has a DEK epoch): the
	// pending file is moved aside, byte for byte, never deleted. That start and
	// the next one on the right database are refused by the DEK epoch guard,
	// whose message names the moved-aside file; putting it back as dek.key
	// recovers every swept row.
	t.Run("database used by another key directory", func(t *testing.T) {
		dir, right, id, aad, pendingBytes := killedAfterSweepCommit(t)

		other := newTestDB(t)
		otherSvc, err := startServerKeys(t, t.TempDir(), other)
		otherSvc.Shutdown()
		if err != nil {
			t.Fatalf("setup: boot another key directory on the other database: %v", err)
		}

		s1, err := startServerKeys(t, dir, other)
		s1.Shutdown()
		if !errors.Is(err, ErrDEKEpochMismatch) {
			t.Errorf("start against a database another key directory uses: err = %v, want ErrDEKEpochMismatch", err)
		}
		if _, serr := os.Lstat(filepath.Join(dir, "dek.key.pending")); !os.IsNotExist(serr) {
			t.Errorf("dek.key.pending still in place after the start (lstat: %v), want it moved aside", serr)
		}
		aside, _ := filepath.Glob(filepath.Join(dir, "dek.key"+unboundPendingDEKInfix+"*"))
		if len(aside) != 1 {
			t.Fatalf("moved-aside pending DEKs = %v, want exactly one; the start must keep the only copy of the swept rows' DEK", aside)
		}
		if got, rerr := os.ReadFile(aside[0]); rerr != nil || !bytes.Equal(got, pendingBytes) { // #nosec G304 -- test temp dir
			t.Fatalf("moved-aside file %s is not the pending DEK byte for byte (read: %v)", aside[0], rerr)
		}

		s2, err := startServerKeys(t, dir, right)
		s2.Shutdown()
		if !errors.Is(err, ErrDEKEpochMismatch) || !strings.Contains(err.Error(), aside[0]) {
			t.Fatalf("start on the right database after the pending DEK was moved aside: err = %v, want ErrDEKEpochMismatch naming %s", err, aside[0])
		}

		if err := os.Rename(aside[0], filepath.Join(dir, "dek.key")); err != nil {
			t.Fatal(err)
		}
		s3, err := startServerKeys(t, dir, right)
		defer s3.Shutdown()
		if err != nil {
			t.Fatalf("start on the right database with the moved-aside DEK put back as dek.key: %v", err)
		}
		if err := decryptsRow(t, s3, right, id, aad); err != nil {
			t.Fatalf("the swept row does not decrypt under the moved-aside DEK: %v", err)
		}
	})
}
