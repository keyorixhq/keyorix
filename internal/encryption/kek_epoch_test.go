package encryption

// kek_epoch_test.go: the KEK epoch (kek_epoch.go, #4992) on SQLite: derivation,
// the start-up check (seed, refuse, complete an interrupted change) and the
// key-change steps. The runtime fence is in kek_epoch_postgres_test.go; the
// end-to-end rotate-kek walks are server/kek_epoch_*_test.go.

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/testutil/fuzzworld"
	"gorm.io/gorm"
)

func kekEpochTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db := fuzzworld.OpenSQLite(t, "file:"+filepath.Join(t.TempDir(), "k.db"), 1)
	fuzzworld.Bootstrap(t, db)
	return db
}

func kekEpochRow(t *testing.T, db *gorm.DB, key string) (string, bool) {
	t.Helper()
	v, found, err := readMetadata(db, key)
	if err != nil {
		t.Fatal(err)
	}
	return v, found
}

func ownKEKEpoch(t *testing.T, svc *Service) string {
	t.Helper()
	e, err := svc.KEKEpoch()
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// The epoch is the same on every replica holding the KEK, differs from the
// other KEK-derived public ids, and moves with rotate-kek.
func TestKEKEpoch_DerivationFollowsTheKEK(t *testing.T) {
	dirA, dirB := t.TempDir(), t.TempDir()
	a := newEpochTestService(t, dirA)
	defer a.Shutdown()
	copyKeyDir(t, dirA, dirB)
	b := newEpochTestService(t, dirB)
	defer b.Shutdown()

	ea := ownKEKEpoch(t, a)
	if !strings.HasPrefix(ea, "kep-") || len(ea) != len("kep-")+32 {
		t.Fatalf("KEK epoch %q, want kep- and 32 hex digits", ea)
	}
	if eb := ownKEKEpoch(t, b); eb != ea {
		t.Fatalf("two replicas with the same key set derive %q and %q", ea, eb)
	}
	_, ack, _ := a.AuditCheckpointKey()
	_, esk, _ := a.EvidenceSignKey()
	for _, id := range []string{ack, esk} {
		if strings.TrimPrefix(id, id[:4]) == strings.TrimPrefix(ea, "kep-") {
			t.Fatalf("KEK epoch %q equals another KEK-derived id %q: it needs its own HKDF label", ea, id)
		}
	}

	var prepared string
	if err := a.RotateKEKPassphraseWithPrepare(epochPass, "kek-epoch-new-passphrase", func(_ []byte, _, e string) error {
		prepared = e
		return nil
	}); err != nil {
		t.Fatalf("rotate KEK: %v", err)
	}
	after := ownKEKEpoch(t, a)
	if after == ea || prepared != after {
		t.Fatalf("after rotate-kek the epoch is %q (before %q, prepare saw %q): want a new epoch, the one prepare was given", after, ea, prepared)
	}
}

// A database a pre-fence binary served has no epoch: the first start records
// this server's, whatever it is, and never refuses.
func TestKEKEpoch_DatabaseWithoutEpochSeedsAndStarts(t *testing.T) {
	db := kekEpochTestDB(t)
	svc := newEpochTestService(t, t.TempDir())
	defer svc.Shutdown()
	if err := upsertMetadata(db, kekEpochNextKey, "kep-of-a-prepared-change"); err != nil {
		t.Fatal(err)
	}
	if err := svc.StartDEKEpochGuard(db, nil); err != nil {
		t.Fatalf("start on a database without a KEK epoch: %v", err)
	}
	if v, found := kekEpochRow(t, db, kekEpochKey); !found || v != ownKEKEpoch(t, svc) {
		t.Fatalf("KEK epoch = %q (found=%v), want this server's %q", v, found, ownKEKEpoch(t, svc))
	}
	if err := svc.StartDEKEpochGuard(db, nil); err != nil {
		t.Fatalf("second start: %v", err)
	}
}

// A server whose KEK is not the database's is refused at start, with
// ErrKEKEpochMismatch and a message that names the fix; nothing is changed.
func TestKEKEpoch_OtherKEKRefusedAtStart(t *testing.T) {
	db := kekEpochTestDB(t)
	svc := newEpochTestService(t, t.TempDir())
	defer svc.Shutdown()
	if err := upsertMetadata(db, kekEpochKey, "kep-the-rotated-kek"); err != nil {
		t.Fatal(err)
	}
	err := svc.StartDEKEpochGuard(db, nil)
	if !errors.Is(err, ErrKEKEpochMismatch) {
		t.Fatalf("start with another KEK: %v, want ErrKEKEpochMismatch", err)
	}
	if errors.Is(err, ErrDEKEpochMismatch) {
		t.Fatalf("refused as a DEK mismatch: %v", err)
	}
	for _, want := range []string{"rotate-kek", "copy the current key files", "kek.salt", "restart", "do not roll back the key Secret"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("refusal %q does not name %q", err, want)
		}
	}
	if v, _ := kekEpochRow(t, db, kekEpochKey); v != "kep-the-rotated-kek" {
		t.Fatalf("a refused start changed the KEK epoch to %q", v)
	}
}

// A key change that committed its key files and lost its last database step:
// the server on the new KEK completes it, the server on the old KEK still
// starts (the stated window) and leaves the record for the new one.
func TestKEKEpoch_InterruptedChangeCompletedByNewKEK(t *testing.T) {
	db := kekEpochTestDB(t)
	oldSvc := newEpochTestService(t, t.TempDir())
	defer oldSvc.Shutdown()
	newSvc := newEpochTestService(t, t.TempDir())
	defer newSvc.Shutdown()
	oldE, newE := ownKEKEpoch(t, oldSvc), ownKEKEpoch(t, newSvc)
	if err := oldSvc.StartDEKEpochGuard(db, nil); err != nil {
		t.Fatal(err)
	}
	if err := PrepareKEKEpochChange(db, oldE, newE); err != nil {
		t.Fatalf("prepare: %v", err)
	}

	if err := verifyOrSeedKEKEpoch(db, oldE); err != nil {
		t.Fatalf("old KEK before the swap: %v", err)
	}
	if v, found := kekEpochRow(t, db, kekEpochNextKey); !found || v != newE {
		t.Fatalf("the old KEK's start removed the record of the change (next=%q found=%v)", v, found)
	}
	if err := verifyOrSeedKEKEpoch(db, newE); err != nil {
		t.Fatalf("new KEK completes the change: %v", err)
	}
	if v, _ := kekEpochRow(t, db, kekEpochKey); v != newE {
		t.Fatalf("KEK epoch = %q after the new KEK's start, want %q", v, newE)
	}
	if _, found := kekEpochRow(t, db, kekEpochNextKey); found {
		t.Fatal("the next row stayed after the change completed")
	}
	if err := verifyOrSeedKEKEpoch(db, oldE); !errors.Is(err, ErrKEKEpochMismatch) {
		t.Fatalf("old KEK after the change completed: %v, want ErrKEKEpochMismatch", err)
	}
}

// The key change: prepare refuses a host whose KEK is not the database's and
// records nothing; commit swaps the epoch and drops the next row; abort drops
// only its own next row.
func TestKEKEpoch_ChangeSteps(t *testing.T) {
	db := kekEpochTestDB(t)
	if err := upsertMetadata(db, kekEpochKey, "kep-current"); err != nil {
		t.Fatal(err)
	}
	if err := PrepareKEKEpochChange(db, "kep-stale-host", "kep-new"); !errors.Is(err, ErrKEKEpochMismatch) {
		t.Fatalf("prepare on a stale host: %v, want ErrKEKEpochMismatch", err)
	}
	if _, found := kekEpochRow(t, db, kekEpochNextKey); found {
		t.Fatal("a refused prepare recorded a next epoch")
	}

	if err := PrepareKEKEpochChange(db, "kep-current", "kep-aborted"); err != nil {
		t.Fatal(err)
	}
	AbortKEKEpochChange(db, "kep-someone-else")
	if v, _ := kekEpochRow(t, db, kekEpochNextKey); v != "kep-aborted" {
		t.Fatalf("abort removed another change's record (next=%q)", v)
	}
	AbortKEKEpochChange(db, "kep-aborted")
	if _, found := kekEpochRow(t, db, kekEpochNextKey); found {
		t.Fatal("abort left its next row")
	}

	if err := PrepareKEKEpochChange(db, "kep-current", "kep-new"); err != nil {
		t.Fatal(err)
	}
	if err := CommitKEKEpochChange(db, "kep-new"); err != nil {
		t.Fatal(err)
	}
	if v, _ := kekEpochRow(t, db, kekEpochKey); v != "kep-new" {
		t.Fatalf("KEK epoch = %q after commit", v)
	}
	if _, found := kekEpochRow(t, db, kekEpochNextKey); found {
		t.Fatal("commit left the next row")
	}
	// A host whose change committed its key files but not the epoch may run the
	// next change: it holds the KEK the next row names.
	if err := PrepareKEKEpochChange(db, "kep-new", "kep-newer"); err != nil {
		t.Fatal(err)
	}
	if err := PrepareKEKEpochChange(db, "kep-newer", "kep-newest"); err != nil {
		t.Fatalf("prepare from the KEK an interrupted change moved to: %v", err)
	}
	if err := PrepareKEKEpochChange(db, "kep-newer", "kep-x"); !errors.Is(err, ErrKEKEpochMismatch) {
		t.Fatalf("prepare from a KEK neither row names any more: %v, want ErrKEKEpochMismatch", err)
	}
}

// A database that was never migrated has nothing to fence: the steps are no-ops.
func TestKEKEpoch_ChangeStepsWithoutSchema(t *testing.T) {
	db := fuzzworld.OpenSQLite(t, "file:"+filepath.Join(t.TempDir(), "empty.db"), 1)
	if err := PrepareKEKEpochChange(db, "kep-a", "kep-b"); err != nil {
		t.Fatal(err)
	}
	if err := CommitKEKEpochChange(db, "kep-b"); err != nil {
		t.Fatal(err)
	}
}
