package encryption

// rotation_marker_legacy_unbound_test.go (KEY-HYGIENE-TAILS-1 item 2): a DEK
// rotation's redo marker written by a binary from before KEY-HYGIENE-1 carries
// no pending-DEK hash, so it cannot say which dek.key.pending its rotation
// staged. Recovery must never promote another key change's pending file on such
// a marker (one that does not unwrap under the directory's KEK): it moves the
// file aside (kept, not deleted) and logs a SECURITY line naming it. The
// older release's own crashed rotation is rotation_marker_legacy_own_rotation_test.go.

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// legacyAsideInfix is the moved-aside file's name after the DEK file's
// (movePendingDEKAside), spelled out so the test also runs, and fails, on a
// tree without it.
const legacyAsideInfix = ".unbound-pending-"

// captureRecoveryLog sends the standard logger to a buffer until the test ends.
func captureRecoveryLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return &buf
}

// TestDEKRotation_LegacyMarkerWithoutHashNeverPromotes: fault 1, the redo
// marker's clear fails after a completed DEK rotation, and the marker is in
// the format of a binary from before KEY-HYGIENE-1 (no pending-sha256); fault
// 2, a later key change crashes after staging dek.key.pending (wrapped under
// a KEK the directory does not have). The next start must come up on the
// rotation's DEK with the rows readable; the pending file is moved aside
// byte for byte, never deleted, and a SECURITY log line names where it went.
// Before, the hashless marker promoted the other change's pending DEK and
// every later start failed to unwrap.
func TestDEKRotation_LegacyMarkerWithoutHashNeverPromotes(t *testing.T) {
	for _, kc := range staleMarkerKeyChanges {
		t.Run(kc.name, func(t *testing.T) {
			dir := t.TempDir()
			db := newTestDB(t)
			svc := newPasswordService(t, dir, staleMarkerPass)

			restore := failMarkerDeletes(t, db)
			if _, err := svc.RotateDEKWithSweep(staleMarkerPass, db); err != nil {
				t.Fatalf("rotate: %v", err)
			}
			restore()
			// An older binary's marker: the key version alone.
			var m models.SystemMetadata
			if err := db.Where("key = ?", dekRotationPromotePendingKey).First(&m).Error; err != nil {
				t.Fatalf("fault 1 not in place: no redo marker: %v", err)
			}
			version, hash := parseDEKRotationMarker(m.Value)
			if hash == "" {
				t.Fatal("the rotation wrote a marker without a hash; the legacy shape is not what this test sets up")
			}
			if err := db.Model(&models.SystemMetadata{}).Where("key = ?", dekRotationPromotePendingKey).Update("value", version).Error; err != nil {
				t.Fatal(err)
			}
			plain := []byte("row written under the rotated DEK")
			ct, _, err := svc.EncryptSecret(plain)
			if err != nil {
				t.Fatal(err)
			}
			dekFile := filepath.Join(dir, "keys", "dek.key")
			rotated, err := os.ReadFile(dekFile)
			if err != nil {
				t.Fatal(err)
			}
			svc.Shutdown()

			changer := newPasswordService(t, dir, staleMarkerPass)
			kc.run(t, changer, staleMarkerPass, kc.label)
			changer.Shutdown()
			foreign, err := os.ReadFile(dekFile + ".pending")
			if err != nil {
				t.Fatalf("fault 2 not in place: no pending DEK after the crash: %v", err)
			}
			if bytes.Equal(foreign, rotated) {
				t.Fatal("the pending file is the active DEK; the test needs another wrap")
			}

			logs := captureRecoveryLog(t)
			boot := NewService(passwordEncConfig(), dir)
			t.Cleanup(boot.Shutdown)
			if err := boot.AcquireExclusiveKeyLock(); err != nil {
				t.Fatal(err)
			}
			if err := boot.ReconcileKeySet(); err != nil {
				t.Fatalf("reconcile: %v", err)
			}
			if err := boot.RecoverInterruptedRotation(db); err != nil {
				t.Fatalf("recover: %v", err)
			}
			if got, err := os.ReadFile(dekFile); err != nil || !bytes.Equal(got, rotated) {
				t.Fatalf("a hashless redo marker promoted another key change's pending DEK: dek.key is not the rotation's DEK any more (%v)", err)
			}
			if err := boot.Initialize(staleMarkerPass); err != nil {
				t.Fatalf("the next start fails after a hashless redo marker met another key change's pending DEK: %v", err)
			}
			if got, err := boot.DecryptSecret(ct); err != nil || !bytes.Equal(got, plain) {
				t.Fatalf("a row under the rotated DEK is unreadable: %v", err)
			}
			if _, err := os.Lstat(dekFile + ".pending"); !os.IsNotExist(err) {
				t.Fatalf("dek.key.pending is still there (lstat err %v)", err)
			}
			aside, err := filepath.Glob(dekFile + legacyAsideInfix + "*")
			if err != nil || len(aside) != 1 {
				t.Fatalf("want one moved-aside pending DEK, got %v (%v)", aside, err)
			}
			if got, err := os.ReadFile(aside[0]); err != nil || !bytes.Equal(got, foreign) {
				t.Fatalf("the moved-aside file is not the pending DEK byte for byte (%v)", err)
			}
			var line string
			for l := range strings.SplitSeq(logs.String(), "\n") {
				if strings.Contains(l, "SECURITY:") && strings.Contains(l, aside[0]) {
					line = l
				}
			}
			if line == "" {
				t.Fatalf("no SECURITY log line names %s; log:\n%s", aside[0], logs.String())
			}
			if redoMarkerPresent(t, db) {
				t.Error("SQLite: the hashless redo marker survived recovery")
			}

			// The start after that is an ordinary one.
			boot.Shutdown()
			again := NewService(passwordEncConfig(), dir)
			t.Cleanup(again.Shutdown)
			if err := again.RecoverInterruptedRotation(db); err != nil {
				t.Fatalf("recover on the following start: %v", err)
			}
			if err := again.Initialize(staleMarkerPass); err != nil {
				t.Fatalf("the following start: %v", err)
			}
			if got, err := os.ReadFile(aside[0]); err != nil || !bytes.Equal(got, foreign) {
				t.Fatalf("the moved-aside file did not survive the following start (%v)", err)
			}
		})
	}
}

// TestDEKRotation_LegacyMarkerWithoutPendingStillSettles: a hashless marker
// with no pending file (the older binary's rotation finished its rename and
// only the clear failed) is settled as before: nothing to promote, the marker
// is cleared on SQLite, the start comes up.
func TestDEKRotation_LegacyMarkerWithoutPendingStillSettles(t *testing.T) {
	dir := t.TempDir()
	db := newTestDB(t)
	svc := newPasswordService(t, dir, staleMarkerPass)
	restore := failMarkerDeletes(t, db)
	if _, err := svc.RotateDEKWithSweep(staleMarkerPass, db); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	restore()
	if err := db.Model(&models.SystemMetadata{}).Where("key = ?", dekRotationPromotePendingKey).Update("value", "v-legacy").Error; err != nil {
		t.Fatal(err)
	}
	svc.Shutdown()
	boot := NewService(passwordEncConfig(), dir)
	t.Cleanup(boot.Shutdown)
	if err := boot.RecoverInterruptedRotation(db); err != nil {
		t.Fatalf("recover: %v", err)
	}
	if err := boot.Initialize(staleMarkerPass); err != nil {
		t.Fatal(err)
	}
	if redoMarkerPresent(t, db) {
		t.Error("the hashless redo marker survived recovery")
	}
	if aside, _ := filepath.Glob(filepath.Join(dir, "keys", "dek.key") + legacyAsideInfix + "*"); len(aside) != 0 {
		t.Errorf("a file was moved aside with no pending DEK present: %v", aside)
	}
}
