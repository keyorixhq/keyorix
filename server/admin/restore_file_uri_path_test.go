// restore_file_uri_path_test.go: `admin restore` must act on the file the server
// opens when storage.database.path is a "file:" URI, not on the raw string
// (SQLITE-PATH-FAMILY-2). Before, only a path holding '?' was refused; a URI
// without one went through restore verbatim, so the restored database landed
// under a name the server never opens.
//
// Not t.Parallel(): package-level cobra flag vars and chdir.
package admin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage"
)

// writeQuotedPathConfig is writeBackupRestoreTestConfig with the path quoted:
// "file::memory:" ends in a colon, which a plain YAML scalar cannot.
func writeQuotedPathConfig(t *testing.T, dir, dbPath string) string {
	t.Helper()
	cfgPath := filepath.Join(dir, "keyorix.yaml")
	content := "storage:\n  type: local\n  database:\n    path: \"" + dbPath + "\"\n  encryption:\n    enabled: true\n    dek_path: dek.key\n    salt_path: kek.salt\n"
	require.NoError(t, os.WriteFile(cfgPath, []byte(content), 0600))
	return cfgPath
}

func countAuditEvents(t *testing.T, dbPath string) int {
	t.Helper()
	db, err := openExistingSQLiteReadOnly(dbPath)
	require.NoError(t, err)
	defer db.Close() //nolint:errcheck
	var n int
	require.NoError(t, db.QueryRow("SELECT COUNT(*) FROM audit_events").Scan(&n))
	return n
}

// TestAdminRestore_SQLite_FileURIPath_RestoresTheFileTheServerOpens restores an
// archive into a fresh target configured with a "file:" URI and proves that the
// database the server opens afterwards (through that same URI) is the restored
// one, at the plain path, with no stray file named after the URI.
func TestAdminRestore_SQLite_FileURIPath_RestoresTheFileTheServerOpens(t *testing.T) {
	for name, spell := range map[string]func(abs string) string{
		"file:":            func(abs string) string { return "file:" + abs },
		"file://":          func(abs string) string { return "file://" + abs },
		"file://localhost": func(abs string) string { return "file://localhost" + abs },
		"fragment":         func(abs string) string { return "file:" + abs + "#frag" },
	} {
		t.Run(name, func(t *testing.T) {
			resetBackupRestoreFlags(t)
			require.NoError(t, i18n.InitializeForTesting())
			t.Setenv("KEYORIX_MASTER_PASSWORD", "test-passphrase-1234")

			srcDir := t.TempDir()
			chdirTest(t, srcDir)
			encCfg := &config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}
			require.NoError(t, encryption.NewService(encCfg, srcDir).Initialize("test-passphrase-1234"))
			configPathFlag = writeBackupRestoreTestConfig(t, srcDir, filepath.Join(srcDir, "secrets.db"))
			srcCfg, err := loadConfig()
			require.NoError(t, err)
			_, err = createStorageClosedAtCleanup(t, srcCfg)
			require.NoError(t, err)
			serveFirstAuditTick(t, srcCfg)
			archive := filepath.Join(t.TempDir(), "backup.tar.gz")
			backupOutput = archive
			require.NoError(t, runAdminBackup(nil, nil))
			want := countAuditEvents(t, filepath.Join(srcDir, "secrets.db"))
			require.Positive(t, want, "test premise: the source database holds audit events")

			dstDir := t.TempDir()
			chdirTest(t, dstDir)
			dstDB := filepath.Join(dstDir, "secrets.db")
			spelling := spell(dstDB)
			configPathFlag = writeQuotedPathConfig(t, dstDir, spelling)
			dstCfg, err := loadConfig()
			require.NoError(t, err)
			require.Equal(t, spelling, dstCfg.Storage.Database.Path, "test premise: the config must carry the URI verbatim")
			restoreInput = archive
			restoreOverwriteExisting = false
			restoreMaxEntryBytes, restoreMaxTotalBytes = 0, 0

			out, err := captureStdout(t, func() error { return runAdminRestore(nil, nil) })
			require.NoError(t, err, "output was:\n%s", out)
			require.Contains(t, out, "verify-audit on the restored database: VALID")

			entries, err := os.ReadDir(dstDir)
			require.NoError(t, err)
			for _, e := range entries {
				require.False(t, strings.HasPrefix(e.Name(), "file:"), "restore left a file named after the URI: %q", e.Name())
			}
			info, err := os.Stat(dstDB)
			require.NoError(t, err, "the restored database must be at the file the URI names")
			require.Equal(t, os.FileMode(restoreFileMode), info.Mode().Perm())

			// What the server opens afterwards, through the same URI.
			db, err := storage.OpenGormDB(dstCfg)
			require.NoError(t, err)
			defer closeGormDB(db)
			var served int64
			require.NoError(t, db.Raw("SELECT COUNT(*) FROM audit_events").Scan(&served).Error)
			require.GreaterOrEqual(t, int(served), want, "the database the server opens is not the restored one")
		})
	}
}

// TestAdminRestore_SQLite_FileURIPath_RefusedWhenItNamesNoFileOrHoldsAQuery: an
// in-memory URI has no file to restore into, and a URI with a query keeps the
// refusal a plain path with '?' has. Nothing is written.
func TestAdminRestore_SQLite_FileURIPath_RefusedWhenItNamesNoFileOrHoldsAQuery(t *testing.T) {
	for name, tc := range map[string]struct{ spelling, want string }{
		"memory":       {"file::memory:", "in-memory"},
		"memory query": {"file:x.db?mode=memory", "holds a '?'"},
		"query":        {"file:%s?_pragma=busy_timeout(5000)", "holds a '?'"},
		"plain memory": {":memory:", "in-memory"},
	} {
		t.Run(name, func(t *testing.T) {
			resetBackupRestoreFlags(t)
			require.NoError(t, i18n.InitializeForTesting())
			t.Setenv("KEYORIX_MASTER_PASSWORD", populatedTargetPassphrase)
			archive, _, _, _, _ := populatedSQLiteRestoreCase(t)
			dir := t.TempDir()
			chdirTest(t, dir)
			spelling := tc.spelling
			if strings.Contains(spelling, "%s") {
				spelling = strings.Replace(spelling, "%s", filepath.Join(dir, "secrets.db"), 1)
			}
			configPathFlag = writeQuotedPathConfig(t, dir, spelling)
			restoreInput = archive
			restoreOverwriteExisting = true
			restoreMaxEntryBytes, restoreMaxTotalBytes = 0, 0

			out, err := captureStdout(t, func() error { return runAdminRestore(nil, nil) })
			require.Error(t, err, "output was:\n%s", out)
			require.Contains(t, err.Error(), tc.want)
			entries, rerr := os.ReadDir(dir)
			require.NoError(t, rerr)
			for _, e := range entries {
				require.NotEqual(t, "secrets.db", e.Name(), "a refused restore must not create the database")
				require.False(t, strings.HasPrefix(e.Name(), "file:"), "a refused restore left %q", e.Name())
			}
		})
	}
}
