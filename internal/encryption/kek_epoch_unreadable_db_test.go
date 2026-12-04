package encryption

// kek_epoch_unreadable_db_test.go: #5095. The four KEK epoch steps started
// with `!db.Migrator().HasTable(&models.SystemMetadata{})` and returned nil;
// gorm's HasTable discards the query error, so an unreadable database looked
// like "no system_metadata table" and the fence failed open (rotate-kek
// printed "KEK epoch recorded" with nothing written).

import (
	"bytes"
	"log"
	"path/filepath"
	"strings"
	"testing"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/testutil/fuzzworld"
)

const (
	unreadableOldEpoch = "kep-00000000000000000000000000000001"
	unreadableNewEpoch = "kep-00000000000000000000000000000002"
)

// captureLog returns what fn logged through the standard logger.
func captureLog(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)
	fn()
	return buf.String()
}

// kekEpochStepResults are the four steps' results against one database
// (AbortKEKEpochChange reports through its WARN line only).
type kekEpochStepResults struct {
	check, prepare, commit error
	abortLog               string
}

func runKEKEpochSteps(t *testing.T, db *gorm.DB) kekEpochStepResults {
	t.Helper()
	return kekEpochStepResults{
		check:    CheckKEKEpoch(db, unreadableOldEpoch),
		prepare:  PrepareKEKEpochChange(db, unreadableOldEpoch, unreadableNewEpoch),
		commit:   CommitKEKEpochChange(db, unreadableNewEpoch),
		abortLog: captureLog(t, func() { AbortKEKEpochChange(db, unreadableNewEpoch) }),
	}
}

const abortWarn = "could not remove the record of an aborted KEK change"

// A database that cannot be read is not "nothing seeded": every step fails
// (Abort, best effort by design, says so).
func TestKEKEpoch_UnreadableDatabaseFailsClosed(t *testing.T) {
	db := kekEpochTestDB(t)
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatal(err)
	}
	r := runKEKEpochSteps(t, db)
	if r.check == nil {
		t.Error("CheckKEKEpoch on a closed database returned nil: a key writer would pass the KEK fence with nothing read")
	}
	if r.prepare == nil {
		t.Error("PrepareKEKEpochChange on a closed database returned nil: the key change would go on with no next epoch recorded")
	}
	if r.commit == nil {
		t.Error("CommitKEKEpochChange on a closed database returned nil: the command reports the epoch recorded with nothing written")
	}
	if !strings.Contains(r.abortLog, abortWarn) {
		t.Errorf("AbortKEKEpochChange on a closed database logged %q, want a WARN containing %q", r.abortLog, abortWarn)
	}
}

// A database without the system_metadata table (never served) still passes
// every step: the first server start seeds the epoch.
func TestKEKEpoch_AbsentTableStillPasses(t *testing.T) {
	db := fuzzworld.OpenSQLite(t, "file:"+filepath.Join(t.TempDir(), "empty.db"), 1)
	r := runKEKEpochSteps(t, db)
	if r.check != nil || r.prepare != nil || r.commit != nil {
		t.Fatalf("no system_metadata table: check=%v prepare=%v commit=%v, want nil for all", r.check, r.prepare, r.commit)
	}
	if strings.Contains(r.abortLog, abortWarn) {
		t.Fatalf("no system_metadata table: AbortKEKEpochChange warned: %q", r.abortLog)
	}
	if ok, err := systemMetadataTablePresent(db); err != nil || ok {
		t.Fatalf("the steps created system_metadata on an unserved database (exists=%v, err=%v)", ok, err)
	}
}

func systemMetadataTablePresent(db *gorm.DB) (bool, error) {
	var n int64
	err := db.Raw("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'system_metadata'").Scan(&n).Error
	return n > 0, err
}
