package encryption

// rotation_protocol_acme_cache_test.go: ADR-126 PR-11 added acme_cache to the
// DEK sweep and bumped dekRotationProtocol to 4 in the same change, so an N-1
// `admin encryption rotate` (protocol 3, no acme_cache sweep) is refused
// against a database a new server recorded, instead of wiping the DEK the ACME
// account and certificate keys are sealed under (the #5097 shape).

import (
	"slices"
	"strconv"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// n1ProtocolWithoutACMECacheSweep is the rotation protocol of the binaries
// before acme_cache was swept.
const n1ProtocolWithoutACMECacheSweep = 3

func TestRotationProtocol_NewServerRecordRefusesN1RotateWithoutACMECache(t *testing.T) {
	if !slices.Contains(sweptTableNames(t, newTestDB(t)), "acme_cache") {
		t.Fatal("premise: this binary's sweep re-encrypts acme_cache")
	}
	for _, before := range []string{"", "2", strconv.Itoa(n1ProtocolWithoutACMECacheSweep)} {
		db := newTestDB(t)
		if before != "" {
			if err := db.Create(&models.SystemMetadata{Key: dekRotationProtocolKey, Value: before}).Error; err != nil {
				t.Fatal(err)
			}
		}
		if err := recordDEKRotationProtocol(db); err != nil {
			t.Fatal(err)
		}
		recorded, err := strconv.Atoi(recordedRotationProtocol(t, db))
		if err != nil {
			t.Fatal(err)
		}
		if recorded <= n1ProtocolWithoutACMECacheSweep {
			t.Errorf("recorded protocol before %q, after a new server's record %d: an N-1 (protocol %d) `admin encryption rotate` "+
				"passes it, skips acme_cache and wipes the DEK the ACME keys are sealed under",
				before, recorded, n1ProtocolWithoutACMECacheSweep)
		}
	}
}

// A database an older binary served (protocol 3) without the acme_cache table
// still rotates with the new binary, which records protocol 4.
func TestRotationProtocol_Protocol3DatabaseWithoutACMECacheRotates(t *testing.T) {
	db := newTestDB(t)
	if err := db.Create(&models.SystemMetadata{Key: dekRotationProtocolKey, Value: "3"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Migrator().DropTable(&models.ACMECacheEntry{}); err != nil {
		t.Fatal(err)
	}
	svc, _ := newTestService(t, "rotation-protocol-acme")
	defer svc.Shutdown()
	if _, err := svc.RotateDEKWithSweep("rotation-protocol-acme", db); err != nil {
		t.Fatalf("rotation of a protocol-3 database by the new binary: %v", err)
	}
	if got, want := recordedRotationProtocol(t, db), strconv.Itoa(dekRotationProtocol); got != want {
		t.Fatalf("recorded protocol after the rotation = %q, want %q", got, want)
	}
}
