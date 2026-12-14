package encryption

// rotation_marker_legacy_own_rotation_test.go (REVFIX-5512-1, review finding F1
// of KEY-HYGIENE-TAILS-1 item 2): a redo marker without a pending-DEK hash is
// what every release up to v0.97.0 writes, so the common case it meets is that
// release's own rotation, crashed between its sweep commit and its rename. The
// pending file is then wrapped under the key directory's own KEK and holds a
// new DEK: recovery must promote it, as it does for a matching hash.

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"gorm.io/gorm"
)

// legacyCrashedRotation runs a DEK rotation in dir that crashes after its
// sweep commit and rewrites its redo marker into an older release's format
// (the key version alone). It returns the pending DEK's bytes.
func legacyCrashedRotation(t *testing.T, dir string, db *gorm.DB) []byte {
	t.Helper()
	svc := newPasswordService(t, dir, staleMarkerPass)
	withRotationCrash("sweep:after-sweep-commit", func() { _, _ = svc.RotateDEKWithSweep(staleMarkerPass, db) })
	svc.Shutdown()
	pending, err := os.ReadFile(filepath.Join(dir, "keys", "dek.key.pending"))
	if err != nil {
		t.Fatalf("the crash left no pending DEK: %v", err)
	}
	var m models.SystemMetadata
	if err := db.Where("key = ?", dekRotationPromotePendingKey).First(&m).Error; err != nil {
		t.Fatalf("the crash left no redo marker: %v", err)
	}
	version, _ := parseDEKRotationMarker(m.Value)
	if err := db.Model(&models.SystemMetadata{}).Where("key = ?", dekRotationPromotePendingKey).Update("value", version).Error; err != nil {
		t.Fatal(err)
	}
	return pending
}

// TestDEKRotation_LegacyMarkerOwnCrashedRotationRecovers: an older release's
// rotation crashed after its sweep commit, then the operator upgrades. The
// start promotes the pending DEK, passes the DEK epoch check, and clears the
// marker. Before, recovery moved the file aside and the start was refused on
// the DEK epoch; the documented manual install was then refused by the key-set
// manifest.
func TestDEKRotation_LegacyMarkerOwnCrashedRotationRecovers(t *testing.T) {
	dir := t.TempDir()
	db := newTestDB(t)
	pending := legacyCrashedRotation(t, dir, db)
	dekFile := filepath.Join(dir, "keys", "dek.key")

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
	if err := s.StartDEKEpochGuard(db, nil); err != nil {
		t.Fatalf("the start after an older release's crashed rotation is refused: %v", err)
	}
	if got, err := os.ReadFile(dekFile); err != nil || !bytes.Equal(got, pending) {
		t.Fatalf("dek.key is not the crashed rotation's pending DEK (%v)", err)
	}
	if aside, _ := filepath.Glob(dekFile + legacyAsideInfix + "*"); len(aside) != 0 {
		t.Errorf("the rotation's own pending DEK was moved aside: %v", aside)
	}
	if redoMarkerPresent(t, db) {
		t.Error("the redo marker survived the promotion")
	}

	// The start after that is an ordinary one, through the key-set manifest.
	s.Shutdown()
	again := NewService(passwordEncConfig(), dir)
	defer again.Shutdown()
	if err := again.AcquireExclusiveKeyLock(); err != nil {
		t.Fatal(err)
	}
	if err := again.ReconcileKeySet(); err != nil {
		t.Fatalf("reconcile on the following start: %v", err)
	}
	if err := again.RecoverInterruptedRotation(db); err != nil {
		t.Fatalf("recover on the following start: %v", err)
	}
	if err := again.Initialize(staleMarkerPass); err != nil {
		t.Fatalf("the following start: %v", err)
	}
	if err := again.StartDEKEpochGuard(db, nil); err != nil {
		t.Fatalf("the following start's epoch check: %v", err)
	}
}

// TestDEKRotation_LegacyMarkerPendingOfTheActiveDEKIsDiscarded: a pending file
// that unwraps to the active DEK carries no new key: it is removed, not
// promoted and not moved aside, and the marker is settled.
func TestDEKRotation_LegacyMarkerPendingOfTheActiveDEKIsDiscarded(t *testing.T) {
	dir := t.TempDir()
	db := newTestDB(t)
	svc := newPasswordService(t, dir, staleMarkerPass)
	svc.Shutdown()
	dekFile := filepath.Join(dir, "keys", "dek.key")
	active, err := os.ReadFile(dekFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dekFile+".pending", active, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.SystemMetadata{Key: dekRotationPromotePendingKey, Value: "v-legacy"}).Error; err != nil {
		t.Fatal(err)
	}

	boot := NewService(passwordEncConfig(), dir)
	defer boot.Shutdown()
	if err := boot.RecoverInterruptedRotation(db); err != nil {
		t.Fatalf("recover: %v", err)
	}
	if err := boot.Initialize(staleMarkerPass); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	if _, err := os.Lstat(dekFile + ".pending"); !os.IsNotExist(err) {
		t.Errorf("the pending copy of the active DEK is still there (lstat err %v)", err)
	}
	if aside, _ := filepath.Glob(dekFile + legacyAsideInfix + "*"); len(aside) != 0 {
		t.Errorf("a copy of the active DEK was moved aside: %v", aside)
	}
	if got, err := os.ReadFile(dekFile); err != nil || !bytes.Equal(got, active) {
		t.Errorf("dek.key changed (%v)", err)
	}
	if redoMarkerPresent(t, db) {
		t.Error("the hashless redo marker survived")
	}
}

// TestDEKRotation_LegacyMarkerWrongPassphraseTouchesNothing: a wrong
// passphrase yields a KEK under which no file unwraps, the pending DEK
// included. That must not read as "another key change's file": Initialize
// fails as it always did, and the pending file and marker stay for the start
// with the right passphrase, which promotes.
func TestDEKRotation_LegacyMarkerWrongPassphraseTouchesNothing(t *testing.T) {
	dir := t.TempDir()
	db := newTestDB(t)
	pending := legacyCrashedRotation(t, dir, db)
	dekFile := filepath.Join(dir, "keys", "dek.key")

	boot := NewService(passwordEncConfig(), dir)
	if err := boot.RecoverInterruptedRotation(db); err != nil {
		t.Fatalf("recover: %v", err)
	}
	if err := boot.Initialize("not-the-passphrase"); err == nil {
		t.Fatal("Initialize with a wrong passphrase succeeded")
	}
	boot.Shutdown()
	if got, err := os.ReadFile(dekFile + ".pending"); err != nil || !bytes.Equal(got, pending) {
		t.Fatalf("a wrong passphrase moved or changed the pending DEK (%v)", err)
	}
	if aside, _ := filepath.Glob(dekFile + legacyAsideInfix + "*"); len(aside) != 0 {
		t.Fatalf("a wrong passphrase moved the pending DEK aside: %v", aside)
	}
	if !redoMarkerPresent(t, db) {
		t.Fatal("a wrong passphrase cleared the redo marker")
	}

	again := NewService(passwordEncConfig(), dir)
	defer again.Shutdown()
	if err := again.RecoverInterruptedRotation(db); err != nil {
		t.Fatalf("recover: %v", err)
	}
	if err := again.Initialize(staleMarkerPass); err != nil {
		t.Fatalf("initialize with the right passphrase: %v", err)
	}
	if got, err := os.ReadFile(dekFile); err != nil || !bytes.Equal(got, pending) {
		t.Fatalf("the start with the right passphrase did not promote the pending DEK (%v)", err)
	}
}
