package encryption

// kek_epoch_postgres_test.go: the KEK epoch's runtime half (kek_epoch.go,
// #4992). The DEK epoch's watcher reads the KEK epoch too: a running replica
// whose KEK the database moved away from stops encrypting, with the DEK fence's
// error, and keeps decrypting. Skips when KEYORIX_TEST_PG_DSN is unset.

import (
	"errors"
	"strings"
	"testing"
)

func TestKEKEpoch_Postgres_RunningReplicaFencedByKEKChangeElsewhere(t *testing.T) {
	db := epochPGDB(t)
	_, _, _, b, node := epochReplicas(t, db)
	if err := b.StartDEKEpochGuard(db, nil); err != nil {
		t.Fatalf("replica B guard: %v", err)
	}
	own := ownKEKEpoch(t, b)
	if v, _ := kekEpochRow(t, db, kekEpochKey); v != own {
		t.Fatalf("KEK epoch after first start = %q, want B's %q", v, own)
	}
	if err := epochWrite(t, b, db, node, 1); err != nil {
		t.Fatalf("write before the KEK change: %v", err)
	}

	// Another host commits a KEK change (its key-change command's last step).
	if err := PrepareKEKEpochChange(db, own, "kep-changed-elsewhere"); err != nil {
		t.Fatal(err)
	}
	if err := CommitKEKEpochChange(db, "kep-changed-elsewhere"); err != nil {
		t.Fatal(err)
	}
	var fenced error
	waitFor(t, "the KEK fence", func() bool {
		_, _, fenced = b.EncryptSecretWithAAD([]byte("x"), []byte("aad"))
		return fenced != nil
	})
	if !errors.Is(fenced, ErrDEKWriteFenced) || !strings.Contains(fenced.Error(), "KEK epoch") {
		t.Fatalf("fenced write error %v, want ErrDEKWriteFenced naming the KEK epoch", fenced)
	}
	if bad := epochUndecryptable(t, b, db, node); len(bad) != 0 {
		t.Fatalf("a KEK-fenced replica must keep decrypting; failed versions %v", bad)
	}

	// The change undone (the epoch names B's KEK again): writes resume.
	if err := CommitKEKEpochChange(db, own); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "writes to resume", func() bool {
		_, _, err := b.EncryptSecretWithAAD([]byte("x"), []byte("aad"))
		return err == nil
	})
}
