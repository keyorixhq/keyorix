package encryption

import (
	"errors"
	"path/filepath"
	"testing"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/testutil/fuzzworld"
)

// #5295 part 2: a recorded rotation protocol that is not an integer is refused
// at server start and left as it was. On SQLite CAST('abc' AS INTEGER) is 0,
// so the keep-higher upsert used to overwrite it with this binary's protocol,
// erasing the value a rotation fails closed on.
func TestStartDEKEpochGuard_SQLiteNonIntegerRotationProtocol_RefusedAndKept(t *testing.T) {
	db := fuzzworld.OpenSQLite(t, "file:"+filepath.Join(t.TempDir(), "p.db"), 1)
	fuzzworld.Bootstrap(t, db)
	svc := newEpochTestService(t, t.TempDir())
	defer svc.Shutdown()
	assertNonIntegerRotationProtocolRefusedAtStart(t, db, svc)
}

// The PostgreSQL start used to fail on the CAST itself (an SQL error naming no
// remedy); it now refuses with the same error as SQLite.
func TestStartDEKEpochGuard_PostgresNonIntegerRotationProtocol_RefusedAndKept(t *testing.T) {
	db := epochPGDB(t)
	_, _, _, b, _ := epochReplicas(t, db)
	assertNonIntegerRotationProtocolRefusedAtStart(t, db, b)
}

func assertNonIntegerRotationProtocolRefusedAtStart(t *testing.T, db *gorm.DB, svc *Service) {
	t.Helper()
	const garbage = "abc"
	if err := db.Create(&models.SystemMetadata{Key: dekRotationProtocolKey, Value: garbage}).Error; err != nil {
		t.Fatal(err)
	}
	err := svc.StartDEKEpochGuard(db, nil)
	if !errors.Is(err, ErrRotationProtocolTooOld) {
		t.Fatalf("server start over a non-integer recorded protocol: want ErrRotationProtocolTooOld, got %v", err)
	}
	if got := recordedRotationProtocol(t, db); got != garbage {
		t.Fatalf("server start replaced the non-integer recorded protocol %q with %q", garbage, got)
	}
	if err := recordDEKRotationProtocol(db); !errors.Is(err, ErrRotationProtocolTooOld) {
		t.Fatalf("recordDEKRotationProtocol over a non-integer value: want ErrRotationProtocolTooOld, got %v", err)
	}
}
