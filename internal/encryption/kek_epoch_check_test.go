package encryption

// kek_epoch_check_test.go: CheckKEKEpoch (kek_epoch.go, #4992), the read-only
// fence of the key writers and `admin backup`, on its own and inside
// RotateDEKWithSweep.

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/testutil/fuzzworld"
)

// The acceptance rule is PrepareKEKEpochChange's, and the check writes nothing.
func TestKEKEpoch_CheckDecisionTable(t *testing.T) {
	const own, other = "kep-own", "kep-rotated-elsewhere"
	cases := []struct {
		name        string
		epoch, next string // "" = no row
		refused     bool
	}{
		{"no epoch seeded yet", "", "", false},
		{"no epoch, a prepared change", "", other, false},
		{"epoch is this KEK", own, "", false},
		{"epoch is this KEK, a change to another prepared", own, other, false},
		{"a change to this KEK committed its key files, not its epoch", other, own, false},
		{"KEK changed elsewhere", other, "", true},
		{"KEK changed elsewhere, another change prepared", other, "kep-third", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			db := kekEpochTestDB(t)
			for k, v := range map[string]string{kekEpochKey: c.epoch, kekEpochNextKey: c.next} {
				if v != "" {
					if err := db.Create(&models.SystemMetadata{Key: k, Value: v}).Error; err != nil {
						t.Fatal(err)
					}
				}
			}
			err := CheckKEKEpoch(db, own)
			if !c.refused {
				if err != nil {
					t.Fatalf("CheckKEKEpoch: %v, want accepted", err)
				}
			} else {
				if !errors.Is(err, ErrKEKEpochMismatch) {
					t.Fatalf("CheckKEKEpoch: %v, want ErrKEKEpochMismatch", err)
				}
				for _, want := range []string{"rotate-kek", "kek.salt", "copy the current key files"} {
					if !strings.Contains(err.Error(), want) {
						t.Fatalf("the refusal must name the cause and the fix (%q): %v", want, err)
					}
				}
			}
			for k, want := range map[string]string{kekEpochKey: c.epoch, kekEpochNextKey: c.next} {
				got, found := kekEpochRow(t, db, k)
				if got != want || found != (want != "") {
					t.Fatalf("CheckKEKEpoch changed %s: %q (found %v), want %q", k, got, found, want)
				}
			}
		})
	}
}

// A database without system_metadata (never served) has nothing to fence, and
// a nil handle is not a refusal either: the callers open the database first.
func TestKEKEpoch_CheckWithoutMetadataTable(t *testing.T) {
	db := fuzzworld.OpenSQLite(t, "file:"+filepath.Join(t.TempDir(), "empty.db"), 1)
	if err := CheckKEKEpoch(db, "kep-own"); err != nil {
		t.Fatalf("no system_metadata table: %v", err)
	}
	if err := CheckKEKEpoch(nil, "kep-own"); err != nil {
		t.Fatalf("nil db: %v", err)
	}
}

// RotateDEKWithSweep runs the check itself, so a DEK rotation entry point that
// does not go through the encryptionops openers (auth-encryption rotate before
// REVIEW-5040-DEEP-2 N1) is still refused on a stale-KEK host, before the new
// DEK is written; on the database's current KEK it rotates.
func TestKEKEpoch_RotateDEKWithSweepFenced(t *testing.T) {
	for _, stale := range []bool{true, false} {
		name := "current KEK"
		if stale {
			name = "KEK changed elsewhere"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			db := kekEpochTestDB(t)
			svc := newEpochTestService(t, dir)
			defer svc.Shutdown()
			epoch := ownKEKEpoch(t, svc)
			if stale {
				epoch = "kep-rotated-elsewhere"
			}
			if err := upsertMetadata(db, kekEpochKey, epoch); err != nil {
				t.Fatal(err)
			}
			dekPath := filepath.Join(dir, "keys", "dek.key")
			before, err := os.ReadFile(dekPath)
			if err != nil {
				t.Fatal(err)
			}
			_, err = svc.RotateDEKWithSweep("epoch-test-passphrase", db)
			after, rerr := os.ReadFile(dekPath)
			if rerr != nil {
				t.Fatal(rerr)
			}
			if !stale {
				if err != nil {
					t.Fatalf("rotate on the database's current KEK: %v", err)
				}
				if bytes.Equal(before, after) {
					t.Fatal("rotate on the database's current KEK did not rewrite dek.key")
				}
				return
			}
			if !errors.Is(err, ErrKEKEpochMismatch) {
				t.Fatalf("rotate on a stale-KEK host: %v, want ErrKEKEpochMismatch (#4992)", err)
			}
			if !bytes.Equal(before, after) {
				t.Fatal("a refused rotate rewrote dek.key")
			}
			if v, _ := kekEpochRow(t, db, kekEpochKey); v != epoch {
				t.Fatalf("a refused rotate changed the KEK epoch to %q", v)
			}
			if _, found := kekEpochRow(t, db, dekEpochKey); found {
				t.Fatal("a refused rotate recorded a DEK epoch")
			}
		})
	}
}
