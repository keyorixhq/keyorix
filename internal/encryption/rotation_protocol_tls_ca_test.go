package encryption

// rotation_protocol_tls_ca_test.go: #5097. #5091 added tls_ca to the DEK sweep
// without bumping dekRotationProtocol, so an N-1 `admin encryption rotate`
// (protocol 2, no tls_ca sweep) passed the protocol check against a database a
// new server had recorded, re-encrypted every row except the private CA's
// issuer key and wiped the old DEK the issuer key was still sealed under.

import (
	"slices"
	"strconv"
	"testing"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// n1ProtocolWithoutTLSCASweep is the rotation protocol of the binaries before
// tls_ca was swept: they rotate every database whose recorded protocol is not
// above it.
const n1ProtocolWithoutTLSCASweep = 2

func sweptTableNames(t *testing.T, db *gorm.DB) []string {
	t.Helper()
	var names []string
	for _, m := range sweptModels() {
		stmt := &gorm.Statement{DB: db}
		if err := stmt.Parse(m); err != nil {
			t.Fatal(err)
		}
		names = append(names, stmt.Schema.Table)
	}
	slices.Sort(names)
	return names
}

// A database a new server (or rotation) has recorded must be refused by an N-1
// rotate, whose sweep leaves tls_ca under the DEK it then wipes. The N-1
// binary's check is `recorded > 2` (refuseNewerRotationProtocol with its own
// constant), so the recorded value must be above 2. A database that already
// recorded 2 (served by a new server before the fix) is raised, not kept.
func TestRotationProtocol_NewServerRecordRefusesN1Rotate(t *testing.T) {
	if !slices.Contains(sweptTableNames(t, newTestDB(t)), "tls_ca") {
		t.Fatal("premise: this binary's sweep re-encrypts tls_ca")
	}
	for _, before := range []string{"", strconv.Itoa(n1ProtocolWithoutTLSCASweep)} {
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
		if n1Refuses := recorded > n1ProtocolWithoutTLSCASweep; !n1Refuses {
			t.Errorf("recorded protocol before %q, after a new server's record %d: an N-1 (protocol %d) `admin encryption rotate` "+
				"passes it, skips tls_ca and wipes the DEK the private CA's issuer key is sealed under",
				before, recorded, n1ProtocolWithoutTLSCASweep)
		}
	}
}

// The upgrade path: a database an older binary served (no recorded protocol,
// or protocol 2) without a tls_ca row, or without the tls_ca table at all,
// still rotates with the new binary, and the rotation records its protocol.
func TestRotationProtocol_OldDatabaseRotatesWithNewBinary(t *testing.T) {
	for _, tc := range []struct {
		name       string
		recorded   string
		dropTLSCAs bool
	}{
		{"no recorded protocol", "", false},
		{"protocol 2", "2", false},
		{"protocol 2, no tls_ca table", "2", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newTestDB(t)
			if tc.recorded != "" {
				if err := db.Create(&models.SystemMetadata{Key: dekRotationProtocolKey, Value: tc.recorded}).Error; err != nil {
					t.Fatal(err)
				}
			}
			if tc.dropTLSCAs {
				if err := db.Migrator().DropTable(&models.TLSCA{}); err != nil {
					t.Fatal(err)
				}
			}
			svc, _ := newTestService(t, "rotation-protocol-upgrade")
			defer svc.Shutdown()
			if _, err := svc.RotateDEKWithSweep("rotation-protocol-upgrade", db); err != nil {
				t.Fatalf("rotation of an older database by the new binary: %v", err)
			}
			if got, want := recordedRotationProtocol(t, db), strconv.Itoa(dekRotationProtocol); got != want {
				t.Fatalf("recorded protocol after the rotation = %q, want %q", got, want)
			}
		})
	}
}
