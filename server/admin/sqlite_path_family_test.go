package admin

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/stretchr/testify/require"
)

// pathSpellings are the ways storage.database.path can name abs: the plain
// path is the control, the rest the server opens through sqlitepath.DatabaseFile.
func pathSpellings(abs string) map[string]string {
	return map[string]string{
		"plain":            abs,
		"file URI":         "file:" + abs,
		"file URI + query": "file:" + abs + "?_pragma=busy_timeout(5000)",
		"plain + query":    abs + "?_pragma=busy_timeout(5000)",
	}
}

func localCfg(dbPath string) *config.Config {
	return &config.Config{Storage: config.StorageConfig{Type: "local", Database: config.DatabaseConfig{Path: dbPath}}}
}

func TestWitnessPathForDatabase_FollowsTheFileTheServerOpens(t *testing.T) {
	abs := filepath.Join(t.TempDir(), "k.db")
	want := auditverify.WitnessPath(abs)
	for name, spelling := range pathSpellings(abs) {
		require.Equal(t, want, witnessPathForDatabase(spelling), name)
		require.Equal(t, want, verifyAuditWitnessPath(localCfg(spelling)), name)
	}
	require.Equal(t, auditverify.WitnessPath("./secrets.db"), witnessPathForDatabase(""))
}

// TestRestoreRefusalChainExists_FindsTheDatabaseUnderAnyPathSpelling: the
// refusal-audit decision reads the target database; a raw stat of a suffixed
// path said "no target database yet" for a live database with an audit chain.
func TestRestoreRefusalChainExists_FindsTheDatabaseUnderAnyPathSpelling(t *testing.T) {
	abs := filepath.Join(t.TempDir(), "k.db")
	db, err := sql.Open("sqlite", abs)
	require.NoError(t, err)
	_, err = db.Exec("CREATE TABLE audit_events (id INTEGER PRIMARY KEY)")
	require.NoError(t, err)
	require.NoError(t, db.Close())

	for name, spelling := range pathSpellings(abs) {
		t.Run(name, func(t *testing.T) {
			exists, why := restoreRefusalChainExists(localCfg(spelling))
			require.True(t, exists, why)
		})
	}
	missing := filepath.Join(t.TempDir(), "absent.db")
	exists, why := restoreRefusalChainExists(localCfg("file:" + missing + "?_pragma=busy_timeout(5000)"))
	require.False(t, exists)
	require.Contains(t, why, "no target database yet")
}

// TestRefuseRestoreIntoAnchorDirs_SeesTheDatabaseDirectoryUnderAnyPathSpelling:
// restore writes into the database's directory, so an anchor directory that is
// that directory is refused whichever way the path is spelled ("file:<dir>" was
// taken for a different directory and let through).
func TestRefuseRestoreIntoAnchorDirs_SeesTheDatabaseDirectoryUnderAnyPathSpelling(t *testing.T) {
	dir := t.TempDir()
	abs := filepath.Join(dir, "k.db")
	old := restoreAnchorDirs
	t.Cleanup(func() { restoreAnchorDirs = old })
	restoreAnchorDirs = nil
	for name, spelling := range pathSpellings(abs) {
		t.Run(name, func(t *testing.T) {
			cfg := localCfg(spelling)
			cfg.Audit.AnchorPublication.Dir = dir
			require.Error(t, refuseRestoreIntoAnchorDirs(cfg), "the database's own directory must not be an anchor directory")
		})
	}
}

// TestInitializeAdminDatabase_CreatesTheRealFileNotTheRawString: init pre-creates
// the file the server opens; the raw string used to leave a stray file named
// after the DSN suffix beside the real database.
func TestInitializeAdminDatabase_CreatesTheRealFileNotTheRawString(t *testing.T) {
	for name, suffixed := range map[string]func(string) string{
		"file URI + query": func(abs string) string { return "file:" + abs + "?_pragma=busy_timeout(5000)" },
		"file URI":         func(abs string) string { return "file:" + abs },
		"plain + query":    func(abs string) string { return abs + "?_pragma=busy_timeout(5000)" },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			abs := filepath.Join(dir, "k.db")
			_, err := captureStdout(t, func() error { return initializeAdminDatabase(localCfg(suffixed(abs))) })
			require.NoError(t, err)
			require.FileExists(t, abs)
			entries, err := os.ReadDir(dir)
			require.NoError(t, err)
			require.Len(t, entries, 1, "only the real database file may be created in %s", dir)
		})
	}
}
