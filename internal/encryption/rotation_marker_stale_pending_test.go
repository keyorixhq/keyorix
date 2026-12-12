package encryption

// rotation_marker_stale_pending_test.go (KEY-HYGIENE-1 F12): a DEK rotation's
// redo marker that outlives its rotation (the clear after the rename is
// best-effort; on PostgreSQL recovery in a key directory without a pending DEK
// keeps it on purpose) must not make the next recovery promote a pending DEK
// some OTHER key change left behind: rotate-kek and migrate-provider stage
// dek.key.pending too, wrapped under a KEK the key directory does not have yet.

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/crypto"
	"gorm.io/gorm"
)

const staleMarkerPass = "stale-marker-passphrase-1"

// failMarkerDeletes makes every DELETE on system_metadata fail until the
// returned func is called.
func failMarkerDeletes(t *testing.T, db *gorm.DB) (restore func()) {
	t.Helper()
	const name = "key-hygiene-1:fail-marker-delete"
	if err := db.Callback().Delete().Before("gorm:delete").Register(name, func(tx *gorm.DB) {
		if tx.Statement.Table == "system_metadata" {
			_ = tx.AddError(errors.New("injected: system_metadata delete failed"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	return func() { _ = db.Callback().Delete().Remove(name) }
}

// keyChangeCrash is a key change that stages dek.key.pending and "crashes"
// before it changes an active key file.
type keyChangeCrash struct {
	name, label string
	run         func(t *testing.T, s *Service, pass, label string)
}

var staleMarkerKeyChanges = []keyChangeCrash{
	{"rotate-kek/after-write-dek-pending", "kek:after-write-dek-pending", func(t *testing.T, s *Service, pass, label string) {
		runRotationWithCrash(s.keyManager, pass, "stale-marker-passphrase-2", label)
	}},
	{"rotate-kek/after-stage-manifest", "kek:after-stage-manifest", func(t *testing.T, s *Service, pass, label string) {
		runRotationWithCrash(s.keyManager, pass, "stale-marker-passphrase-2", label)
	}},
	{"migrate-provider/after-write-dek-pending", "rewrap:after-write-dek-pending", func(t *testing.T, s *Service, _, label string) {
		kek := bytes.Repeat([]byte{0x5A}, crypto.KEKSize)
		kekFile := filepath.Join(t.TempDir(), "new.kek")
		if err := os.WriteFile(kekFile, kek, 0o600); err != nil {
			t.Fatal(err)
		}
		withRotationCrash(label, func() {
			_ = s.RewrapDEKWithProvider(crypto.NewFileKeyProvider(kekFile))
		})
	}},
}

// withRotationCrash runs fn with rotationCheckpoint panicking at label and
// swallows that panic (a process crash at the checkpoint).
func withRotationCrash(label string, fn func()) {
	prev := rotationCheckpoint
	rotationCheckpoint = func(l string) {
		if l == label {
			panic(rotationCrash{l})
		}
	}
	defer func() {
		rotationCheckpoint = prev
		if r := recover(); r != nil {
			if _, ok := r.(rotationCrash); !ok {
				panic(r)
			}
		}
	}()
	fn()
}

// TestDEKRotation_StaleMarkerDoesNotPromoteAnotherKeyChangesPendingDEK: fault
// 1, the redo marker's clear fails after a completed DEK rotation; fault 2, a
// later key change crashes after staging dek.key.pending. The next start (key
// set reconcile, rotation recovery, Initialize with the unchanged passphrase)
// must come up on the rotation's DEK with the rows readable. Before, recovery
// took the stale marker as its own and promoted the other change's pending DEK,
// wrapped under a KEK the directory did not have: every later start failed.
func TestDEKRotation_StaleMarkerDoesNotPromoteAnotherKeyChangesPendingDEK(t *testing.T) {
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
			if !redoMarkerPresent(t, db) {
				t.Fatal("fault 1 not in place: the redo marker was cleared")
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

			// The key change runs from a fresh process on the same key directory
			// (no rotation recovery in between: on PostgreSQL openKeyWriter's
			// recovery keeps a marker it finds without a pending DEK).
			changer := newPasswordService(t, dir, staleMarkerPass)
			kc.run(t, changer, staleMarkerPass, kc.label)
			changer.Shutdown()
			if _, err := os.Stat(dekFile + ".pending"); err != nil {
				t.Fatalf("fault 2 not in place: no pending DEK after the crash: %v", err)
			}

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
			if err := boot.Initialize(staleMarkerPass); err != nil {
				t.Fatalf("the next start fails after a stale redo marker met another key change's pending DEK: %v", err)
			}
			if got, err := os.ReadFile(dekFile); err != nil || !bytes.Equal(got, rotated) {
				t.Fatalf("dek.key is not the rotation's DEK any more (%v)", err)
			}
			if got, err := boot.DecryptSecret(ct); err != nil || !bytes.Equal(got, plain) {
				t.Fatalf("a row under the rotated DEK is unreadable: %v", err)
			}
			if redoMarkerPresent(t, db) {
				t.Error("SQLite: the stale redo marker survived recovery")
			}
		})
	}
}

// TestDEKRotation_MarkerWithMatchingPendingHashStillPromotes: the hash does not
// get in the way of the recovery it exists for. A crash after the sweep commit,
// before the pending -> active rename, is finished by the next start.
func TestDEKRotation_MarkerWithMatchingPendingHashStillPromotes(t *testing.T) {
	dir := t.TempDir()
	db := newTestDB(t)
	svc := newPasswordService(t, dir, staleMarkerPass)
	withRotationCrash("sweep:after-sweep-commit", func() {
		_, _ = svc.RotateDEKWithSweep(staleMarkerPass, db)
	})
	svc.Shutdown()
	dekFile := filepath.Join(dir, "keys", "dek.key")
	pending, err := os.ReadFile(dekFile + ".pending")
	if err != nil {
		t.Fatalf("no pending DEK after a crash after the sweep commit: %v", err)
	}
	if !redoMarkerPresent(t, db) {
		t.Fatal("no redo marker after the sweep commit")
	}
	boot := NewService(passwordEncConfig(), dir)
	t.Cleanup(boot.Shutdown)
	if err := boot.RecoverInterruptedRotation(db); err != nil {
		t.Fatalf("recover: %v", err)
	}
	if err := boot.Initialize(staleMarkerPass); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(dekFile); err != nil || !bytes.Equal(got, pending) {
		t.Fatalf("the committed rotation's pending DEK was not promoted (%v)", err)
	}
	if redoMarkerPresent(t, db) {
		t.Error("the redo marker survived a completed recovery")
	}
}
