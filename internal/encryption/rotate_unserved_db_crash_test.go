package encryption

// rotate_unserved_db_crash_test.go: a DEK rotation run against a database no
// server has started yet (`admin encryption rotate` right after init: no DEK
// epoch, no rotation protocol, no encrypted row) and killed after it staged
// dek.key.pending but before its sweep committed. The next start must settle
// that leftover like any other uncommitted rotation (move it aside, start on
// the old DEK), not refuse it as another database's staged key
// (ErrPendingDEKWithoutDEKEpoch): the rotation records the rotation protocol
// before it stages the file, so the database it ran against is recognisable.
// Found by FuzzCrashpoint (server/faultops, ops [4], cut after call 1).

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
)

func TestRotateDEKWithSweep_KillAfterPendingWrite_UnservedEmptyDB_StartRecovers(t *testing.T) {
	const passphrase = "unserved-db-pass"
	db := newTestDB(t)
	svc, dir := newTestService(t, passphrase)
	dekBefore := append([]byte(nil), captureCurrentDEK(t, svc)...)

	prev := rotationCheckpoint
	rotationCheckpoint = func(label string) {
		if label == "sweep:after-write-dek-pending" {
			panic(rotationCrash{label})
		}
	}
	func() {
		defer func() {
			rotationCheckpoint = prev
			r := recover()
			if r == nil {
				t.Fatalf("expected the simulated crash to interrupt RotateDEKWithSweep, but it ran to completion")
			}
			if _, ok := r.(rotationCrash); !ok {
				panic(r)
			}
		}()
		_, _ = svc.RotateDEKWithSweep(passphrase, db)
	}()
	svc.Shutdown()

	pending := filepath.Join(dir, "dek.key.pending")
	if _, err := os.Stat(pending); err != nil {
		t.Fatalf("precondition: the crash must leave dek.key.pending: %v", err)
	}

	// The next start, in server order: recovery, Initialize, DEK epoch guard.
	rec := NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, dir)
	t.Cleanup(rec.Shutdown)
	if err := rec.RecoverInterruptedRotation(db); err != nil {
		if errors.Is(err, ErrPendingDEKWithoutDEKEpoch) {
			t.Fatalf("a rotation that crashed before its commit on this (unserved, empty) database is refused as another database's staged key: %v", err)
		}
		t.Fatalf("RecoverInterruptedRotation: %v", err)
	}
	if _, err := os.Stat(pending); !os.IsNotExist(err) {
		t.Fatalf("dek.key.pending of an uncommitted rotation is still in place after recovery (stat err: %v)", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	aside := false
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "dek.key.unbound-pending-") {
			aside = true
		}
	}
	if !aside {
		t.Fatalf("the uncommitted rotation's pending DEK was not kept aside (key directory: %v)", entries)
	}
	if err := rec.Initialize(passphrase); err != nil {
		t.Fatalf("Initialize after recovery: %v", err)
	}
	if string(captureCurrentDEK(t, rec)) != string(dekBefore) {
		t.Fatal("after an uncommitted rotation the active DEK must still be the old one")
	}
	if err := rec.StartDEKEpochGuard(db, func() {}); err != nil {
		t.Fatalf("DEK epoch guard after recovery: %v", err)
	}
}
