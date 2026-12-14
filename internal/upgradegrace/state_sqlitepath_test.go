package upgradegrace

import (
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	appstorage "github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/require"
)

// existingDatabaseWithUser creates a real SQLite file holding one user: an
// upgraded deployment, which must never be reported as a fresh install.
func existingDatabaseWithUser(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "k.db")
	db, err := appstorage.OpenGormDB(&config.Config{Storage: config.StorageConfig{Type: "local", Database: config.DatabaseConfig{Path: path}}})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&models.User{}))
	require.NoError(t, db.Create(&models.User{Username: "root", UsernameFolded: "root"}).Error)
	closeGormDB(db)
	return path
}

func inspectLocal(dbPath string) State {
	return Inspect(&config.Config{Storage: config.StorageConfig{Type: "local", Database: config.DatabaseConfig{Path: dbPath}}})
}

// TestInspect_ExistingDatabaseIsNotFreshUnderAnyPathSpelling: the server opens
// the file a DSN suffix or "file:" URI names, so Inspect must stat that file,
// not the raw string (a raw stat said NotExist and reported "fresh install",
// which skips the upgrade-grace logic of a live deployment).
func TestInspect_ExistingDatabaseIsNotFreshUnderAnyPathSpelling(t *testing.T) {
	abs := existingDatabaseWithUser(t)
	spellings := map[string]string{
		"plain":            abs,
		"file URI":         "file:" + abs,
		"file URI + query": "file:" + abs + "?_pragma=busy_timeout(5000)",
		"plain + query":    abs + "?_pragma=busy_timeout(5000)",
	}
	for name, spelling := range spellings {
		t.Run(name, func(t *testing.T) {
			st := inspectLocal(spelling)
			require.False(t, st.FailClosed, st.Why)
			require.False(t, st.Fresh, "an existing database with users is an upgrade, got: %s", st.Why)
		})
	}
}

// TestInspect_MissingAndInMemoryKeepTheirMeaning: a suffixed path to a file
// that does not exist is still a fresh install, and an in-memory database
// (no file to stat) still goes to the normal open path as before.
func TestInspect_MissingAndInMemoryKeepTheirMeaning(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent.db")
	for _, spelling := range []string{missing, "file:" + missing + "?_pragma=busy_timeout(5000)", missing + "?_pragma=busy_timeout(5000)"} {
		st := inspectLocal(spelling)
		require.True(t, st.Fresh, "%q: %s", spelling, st.Why)
		require.False(t, st.FailClosed, st.Why)
	}
	st := inspectLocal(":memory:")
	require.True(t, st.Fresh, st.Why) // an empty in-memory database has no users
}
