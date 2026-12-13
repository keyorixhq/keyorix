package encryption

// rotation_marker_legacy_unbound_postgres_test.go (KEY-HYGIENE-TAILS-1 item 2):
// TestDEKRotation_LegacyMarkerWithoutHashNeverPromotes on real PostgreSQL,
// where recovery leaves the marker for clearCompletedRotationMarker. The same
// two faults as TestDEKRotation_Postgres_StaleMarkerDoesNotPromoteAnotherKeyChangesPendingDEK,
// with the marker in the format of a binary from before KEY-HYGIENE-1 (no
// pending-DEK hash). Skips when KEYORIX_TEST_PG_DSN is unset (pg-gated).

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestDEKRotation_Postgres_LegacyMarkerWithoutHashNeverPromotes(t *testing.T) {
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
			// An older binary's marker: the key version alone.
			var m models.SystemMetadata
			if err := db.Where("key = ?", dekRotationPromotePendingKey).First(&m).Error; err != nil {
				t.Fatalf("fault 1 not in place: no redo marker: %v", err)
			}
			version, _ := parseDEKRotationMarker(m.Value)
			if err := db.Model(&models.SystemMetadata{}).Where("key = ?", dekRotationPromotePendingKey).Update("value", version).Error; err != nil {
				t.Fatal(err)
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
			foreign, err := os.ReadFile(dekFile + ".pending")
			if err != nil {
				t.Fatalf("fault 2 not in place: no pending DEK after the crash: %v", err)
			}

			boot, err := bootLike(t, db, dirA)
			if err != nil {
				t.Fatalf("the next start fails after a hashless redo marker met another key change's pending DEK: %v", err)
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
			aside, err := filepath.Glob(dekFile + legacyAsideInfix + "*")
			if err != nil || len(aside) != 1 {
				t.Fatalf("want one moved-aside pending DEK, got %v (%v)", aside, err)
			}
			if got, err := os.ReadFile(aside[0]); err != nil || !bytes.Equal(got, foreign) {
				t.Fatalf("the moved-aside file is not the pending DEK byte for byte (%v)", err)
			}
			if redoMarkerPresent(t, db) {
				t.Error("the hashless redo marker survived a start on the database's current DEK")
			}
		})
	}
}
