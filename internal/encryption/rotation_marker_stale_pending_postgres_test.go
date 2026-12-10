package encryption

// rotation_marker_stale_pending_postgres_test.go: the KEY-HYGIENE-1 F12 two-fault
// case on real PostgreSQL, where it is reachable from the admin commands: the
// recovery openKeyWriter runs before rotate-kek / migrate-provider keeps a redo
// marker it finds in a key directory without a pending DEK (it may be another
// directory's rotation). Skips when KEYORIX_TEST_PG_DSN is unset (pg-gated).

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDEKRotation_Postgres_StaleMarkerDoesNotPromoteAnotherKeyChangesPendingDEK(t *testing.T) {
	for _, kc := range staleMarkerKeyChanges {
		t.Run(kc.name, func(t *testing.T) {
			db := epochPGDB(t)
			dirA, _, a, b, node := epochReplicas(t, db)
			b.Shutdown()
			if err := epochWrite(t, a, db, node, 1); err != nil {
				t.Fatal(err)
			}

			// Fault 1: the rotation completes but its marker delete fails. The
			// fault is armed after the sweep commit: before it, the rotation
			// clears an earlier marker and must succeed.
			var restore func()
			withRotationHook("sweep:after-sweep-commit", func() { restore = failMarkerDeletes(t, db) }, func() {
				if _, err := a.RotateDEKWithSweep(epochPass, db); err != nil {
					t.Fatalf("rotate: %v", err)
				}
			})
			restore()
			if !redoMarkerPresent(t, db) {
				t.Fatal("fault 1 not in place: the redo marker was cleared")
			}
			if err := epochWrite(t, a, db, node, 2); err != nil {
				t.Fatal(err)
			}
			dekFile := filepath.Join(dirA, "keys", "dek.key")
			rotated, err := os.ReadFile(dekFile)
			if err != nil {
				t.Fatal(err)
			}
			a.Shutdown()

			// The admin key change: openKeyWriter's recovery keeps the marker (no
			// pending DEK here), then fault 2 crashes the change after staging.
			changer := newEpochTestService(t, dirA)
			if err := changer.RecoverInterruptedRotation(db); err != nil {
				t.Fatalf("pre-change recovery: %v", err)
			}
			if !redoMarkerPresent(t, db) {
				t.Fatal("PostgreSQL recovery without a pending DEK cleared the marker; the case is not reachable any more")
			}
			kc.run(t, changer, epochPass, kc.label)
			changer.Shutdown()
			if _, err := os.Stat(dekFile + ".pending"); err != nil {
				t.Fatalf("fault 2 not in place: no pending DEK after the crash: %v", err)
			}

			boot, err := bootLike(t, db, dirA)
			if err != nil {
				t.Fatalf("the next start fails after a stale redo marker met another key change's pending DEK: %v", err)
			}
			if got, err := os.ReadFile(dekFile); err != nil || string(got) != string(rotated) {
				t.Fatalf("dek.key is not the rotation's DEK any more (%v)", err)
			}
			if bad := epochUndecryptable(t, boot, db, node); len(bad) != 0 {
				t.Fatalf("versions %v are undecryptable after the start", bad)
			}
			if _, err := os.Stat(dekFile + ".pending"); !os.IsNotExist(err) {
				t.Fatalf("the other key change's pending DEK is still there: %v", err)
			}
			if redoMarkerPresent(t, db) {
				t.Error("the stale redo marker survived a start on the database's current DEK")
			}
		})
	}
}

// withRotationHook runs fn with hook called once at rotationCheckpoint label.
func withRotationHook(label string, hook, fn func()) {
	prev := rotationCheckpoint
	rotationCheckpoint = func(l string) {
		if l == label {
			hook()
		}
	}
	defer func() { rotationCheckpoint = prev }()
	fn()
}
