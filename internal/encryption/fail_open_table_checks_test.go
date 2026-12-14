package encryption

// fail_open_table_checks_test.go: item 3 of #5095's family sweep. Each of
// these skipped its work when gorm's HasTable said "no table", and HasTable
// says that for a database it could not read: a rotation recovery discarded
// the pending DEK, the tls_ca sweep and its verifier skipped the private CA's
// issuer key, and the start-up decrypt probe passed.

import (
	"os"
	"path/filepath"
	"testing"

	"gorm.io/gorm"
)

func closedDB(t *testing.T) *gorm.DB {
	t.Helper()
	db := newTestDB(t)
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatal(err)
	}
	return db
}

// On an unreadable database the redo marker is unknown, so the pending DEK
// (possibly the only copy of the key a committed sweep re-encrypted under)
// must be kept and start-up refused.
func TestRecoverInterruptedRotation_UnreadableDatabaseKeepsPendingDEK(t *testing.T) {
	svc, dir := newTestService(t, "recover-unreadable")
	defer svc.Shutdown()
	pending := filepath.Join(dir, svc.keyManager.dekPath+".pending")
	if err := os.WriteFile(pending, []byte("pending DEK stand-in"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := svc.RecoverInterruptedRotation(closedDB(t))
	if _, statErr := os.Lstat(pending); statErr != nil {
		t.Fatalf("an unreadable database discarded the pending DEK (recover returned %v)", err)
	}
	if err == nil {
		t.Fatal("RecoverInterruptedRotation on an unreadable database returned nil")
	}
}

func TestSweepTLSCA_UnreadableDatabaseFails(t *testing.T) {
	oldSvc, _ := newTestService(t, "tlsca-unreadable-old")
	defer oldSvc.Shutdown()
	newSvc, _ := newTestService(t, "tlsca-unreadable-new")
	defer newSvc.Shutdown()
	db := closedDB(t)
	if _, err := sweepTLSCA(db, oldSvc.encryptionService, newSvc.encryptionService, newSvc.keyManager.GetKeyVersion(), false); err == nil {
		t.Error("sweepTLSCA on an unreadable database returned nil: the rotation would skip the issuer key and wipe its DEK")
	}
	if _, _, err := readSweptTLSCA(db, 0, sweepBatchSize); err == nil {
		t.Error("readSweptTLSCA on an unreadable database returned nil: the sweep verifier would pass tls_ca unread")
	}
}

func TestProbeDecryptsNewestSecretVersion_UnreadableDatabaseFails(t *testing.T) {
	svc, _ := newTestService(t, "probe-unreadable")
	defer svc.Shutdown()
	if _, err := svc.probeDecryptsNewestSecretVersion(closedDB(t)); err == nil {
		t.Fatal("probeDecryptsNewestSecretVersion on an unreadable database returned nil")
	}
}

func TestSweepACMECache_UnreadableDatabaseFails(t *testing.T) {
	oldSvc, _ := newTestService(t, "acme-unreadable-old")
	defer oldSvc.Shutdown()
	newSvc, _ := newTestService(t, "acme-unreadable-new")
	defer newSvc.Shutdown()
	db := closedDB(t)
	if _, err := sweepACMECache(db, oldSvc.encryptionService, newSvc.encryptionService, newSvc.keyManager.GetKeyVersion(), false); err == nil {
		t.Error("sweepACMECache on an unreadable database returned nil: the rotation would skip the ACME keys and wipe their DEK")
	}
	if _, _, err := readSweptACMECache(db, 0, sweepBatchSize); err == nil {
		t.Error("readSweptACMECache on an unreadable database returned nil: the sweep verifier would pass acme_cache unread")
	}
}
