// restore_uri_metachar_path_test.go: the checks `admin restore` runs against
// an existing SQLite target must read the file at storage.database.path even
// when that path holds a byte a SQLite URI gives a meaning ('#', '?', '%')
// (docs/findings/2026-12-11-FINDING-restore-guards-skip-hash-db-path.md).
//
// The target is built in a plain directory and the directory then renamed, so
// the file is literally at the configured path for every name.
//
// A '?' is different: the server's own open cuts a plain path there, so
// restore refuses such a path outright (the last tests below).
//
// It does NOT verify: PostgreSQL, `admin backup` or `admin encryption rotate`
// on such a path, or a "file:" URI spelling of storage.database.path.
//
// Not t.Parallel(): package-level cobra flag vars and chdir.
package admin

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// "plain" is the control: every refusal asserted below must hold there too.
var restoreURIMetacharDirs = []string{"plain", "data#1", "data%41", "data%zz"}

// populatedRestoreTargetAt is populatedSQLiteRestoreCase with the target
// database moved into a directory named dirName, after prepare ran on it.
func populatedRestoreTargetAt(t *testing.T, dirName string, prepare func(cfg *config.Config)) (archive string, tgt populatedTarget, dbPath string) {
	t.Helper()
	archive, dstCfg, _, tgt, builtPath := populatedSQLiteRestoreCase(t)
	holding := filepath.Join(tgt.dir, "holding")
	require.NoError(t, os.Mkdir(holding, 0o700))
	if prepare != nil {
		prepare(dstCfg)
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		err := os.Rename(builtPath+suffix, filepath.Join(holding, "secrets.db"+suffix))
		if suffix == "" || !os.IsNotExist(err) {
			require.NoError(t, err)
		}
	}
	require.NoError(t, os.Rename(holding, filepath.Join(tgt.dir, dirName)))
	dbPath = filepath.Join(tgt.dir, dirName, "secrets.db")
	configPathFlag = writeBackupRestoreTestConfig(t, tgt.dir, dbPath)
	cfg, err := loadConfig()
	require.NoError(t, err)
	require.Equal(t, dbPath, cfg.Storage.Database.Path, "test premise: the config must carry the path verbatim")
	return archive, tgt, dbPath
}

func TestAdminRestore_SQLite_URIMetacharPath_PopulatedTargetRefused(t *testing.T) {
	for _, name := range restoreURIMetacharDirs {
		t.Run(name, func(t *testing.T) {
			resetBackupRestoreFlags(t)
			require.NoError(t, i18n.InitializeForTesting())
			t.Setenv("KEYORIX_MASTER_PASSWORD", populatedTargetPassphrase)
			archive, tgt, dbPath := populatedRestoreTargetAt(t, name, nil)
			sum := fileSHA256(t, dbPath)

			restoreInput = archive
			restoreOverwriteExisting = true
			restoreMaxEntryBytes, restoreMaxTotalBytes = 0, 0
			out, err := captureStdout(t, func() error { return runAdminRestore(nil, nil) })
			require.ErrorIs(t, err, ErrRestoreTargetPopulated, "output was:\n%s", out)
			require.Contains(t, err.Error(), "secret_versions")
			require.Equal(t, sum, fileSHA256(t, dbPath), "a refused restore must leave the database byte-identical")
			require.NoFileExists(t, filepath.Join(tgt.dir, "data"), "a check created a database at the path cut at the metacharacter")
		})
	}
}

// auditEventCountsAt counts the audit events in the database file at dbPath,
// split into the refusal records `admin restore` itself appends
// (restore_refusal_audit.go) and every other event.
func auditEventCountsAt(t *testing.T, dbPath string) (refusals, others int) {
	t.Helper()
	db, err := openExistingSQLiteReadOnly(dbPath)
	require.NoError(t, err)
	defer db.Close() //nolint:errcheck
	require.NoError(t, db.QueryRow("SELECT COUNT(*) FROM audit_events WHERE event_type = ?", restoreRefusedEvent).Scan(&refusals))
	require.NoError(t, db.QueryRow("SELECT COUNT(*) FROM audit_events WHERE event_type <> ?", restoreRefusedEvent).Scan(&others))
	return refusals, others
}

// A rollback refusal is recorded in the destination's own audit chain, so the
// file is not byte-identical afterwards. What must hold is that the refusal was
// decided against, and recorded in, the file at the configured path: exactly one
// refusal row, every other event untouched, and no database at the path the
// server's own open would have cut at the metacharacter.
func TestAdminRestore_SQLite_URIMetacharPath_BehindDestinationAuditTrailRefused(t *testing.T) {
	for _, name := range restoreURIMetacharDirs {
		t.Run(name, func(t *testing.T) {
			resetBackupRestoreFlags(t)
			require.NoError(t, i18n.InitializeForTesting())
			t.Setenv("KEYORIX_MASTER_PASSWORD", populatedTargetPassphrase)
			archive, tgt, dbPath := populatedRestoreTargetAt(t, name, func(cfg *config.Config) {
				db, err := storage.OpenGormDB(cfg)
				require.NoError(t, err)
				defer closeGormDB(db)
				success := true
				for range 50 {
					require.NoError(t, db.Create(&models.AuditEvent{EventType: "secret.read", Success: &success, EventTime: time.Now().UTC()}).Error)
				}
			})
			refusalsBefore, othersBefore := auditEventCountsAt(t, dbPath)
			require.Zero(t, refusalsBefore, "test premise: no refusal recorded yet")

			restoreInput = archive
			restoreOverwriteExisting = true
			restoreReplaceExistingData = true
			restoreAllowRollback = false
			restoreMaxEntryBytes, restoreMaxTotalBytes = 0, 0
			out, err := captureStdout(t, func() error { return runAdminRestore(nil, nil) })
			require.Error(t, err, "an archive behind the destination's audit trail must be refused; output was:\n%s", out)
			require.Contains(t, err.Error(), "BEHIND this host's own last known state")
			require.Contains(t, err.Error(), "destination database's own audit trail")
			refusalsAfter, othersAfter := auditEventCountsAt(t, dbPath)
			require.Equal(t, 1, refusalsAfter, "the refusal must be recorded once, in the database at the configured path")
			require.Equal(t, othersBefore, othersAfter, "a refused restore must not change any other audit event")
			require.NoFileExists(t, filepath.Join(tgt.dir, "data"), "a check created a database at the path cut at the metacharacter")
		})
	}
}

func TestAdminRestore_SQLite_URIMetacharPath_NewerRotationProtocolRefused(t *testing.T) {
	for _, name := range restoreURIMetacharDirs {
		t.Run(name, func(t *testing.T) {
			resetBackupRestoreFlags(t)
			require.NoError(t, i18n.InitializeForTesting())
			t.Setenv("KEYORIX_MASTER_PASSWORD", populatedTargetPassphrase)
			archive, _, dbPath := populatedRestoreTargetAt(t, name, func(cfg *config.Config) {
				db, err := storage.OpenGormDB(cfg)
				require.NoError(t, err)
				defer closeGormDB(db)
				recordFutureRotationProtocol(t, db)
			})
			sum := fileSHA256(t, dbPath)

			out, err := runReplacingRestore(t, archive)
			require.ErrorIs(t, err, encryption.ErrRotationProtocolTooOld, "output was:\n%s", out)
			require.Equal(t, sum, fileSHA256(t, dbPath), "a refused restore must leave the database byte-identical")
		})
	}
}

// The deployment the server itself creates for a path with '?': its live
// database is the path CUT at the '?'. Restore's checks stat the whole string,
// found nothing, and its staged database (also opened by the server's code)
// was the live one: --overwrite-existing alone wrote into it.
func TestAdminRestore_SQLite_QuestionMarkPath_LiveDatabaseUntouched(t *testing.T) {
	for name, spelling := range map[string]struct{ configured, live string }{
		"directory":  {configured: "data?1/secrets.db", live: "data"},
		"parameters": {configured: "secrets.db?_busy_timeout=5000", live: "secrets.db"},
	} {
		t.Run(name, func(t *testing.T) {
			resetBackupRestoreFlags(t)
			require.NoError(t, i18n.InitializeForTesting())
			t.Setenv("KEYORIX_MASTER_PASSWORD", populatedTargetPassphrase)
			archive, _, _, _, _ := populatedSQLiteRestoreCase(t)
			dir := t.TempDir()
			chdirTest(t, dir)
			initTargetKeys(t, dir)
			configPathFlag = writeBackupRestoreTestConfig(t, dir, filepath.Join(dir, "")+"/"+spelling.configured)
			cfg, err := loadConfig()
			require.NoError(t, err)
			st, err := createStorageClosedAtCleanup(t, cfg)
			require.NoError(t, err)
			db, err := storage.OpenGormDB(cfg)
			require.NoError(t, err)
			seedDeploymentRows(t, db, dir, "dst")
			closeGormDB(db)
			closeTestStorage(st)
			live := filepath.Join(dir, spelling.live)
			require.FileExists(t, live, "test premise: the server opens the path cut at '?'")
			sum, keys := fileSHA256(t, live), readKeyFiles(t, dir)

			restoreInput = archive
			restoreOverwriteExisting = true
			restoreMaxEntryBytes, restoreMaxTotalBytes = 0, 0
			out, err := captureStdout(t, func() error { return runAdminRestore(nil, nil) })
			require.Error(t, err, "output was:\n%s", out)
			require.Equal(t, sum, fileSHA256(t, live), "restore wrote into the live database; error was: %v", err)
			require.Equal(t, keys, readKeyFiles(t, dir))
			require.Contains(t, err.Error(), "holds a '?'")
			require.NotContains(t, out, "Running migrations")
		})
	}
}

// A database literally at a path with '?' (copied there by hand) is refused by
// the same check, with every override flag set.
func TestAdminRestore_SQLite_QuestionMarkPath_Refused(t *testing.T) {
	for _, name := range []string{"data?1", "data?mode=rwc#x"} {
		t.Run(name, func(t *testing.T) {
			resetBackupRestoreFlags(t)
			require.NoError(t, i18n.InitializeForTesting())
			t.Setenv("KEYORIX_MASTER_PASSWORD", populatedTargetPassphrase)
			archive, tgt, dbPath := populatedRestoreTargetAt(t, name, nil)
			sum := fileSHA256(t, dbPath)

			out, err := runReplacingRestore(t, archive)
			require.Error(t, err, "output was:\n%s", out)
			require.Contains(t, err.Error(), "holds a '?'")
			require.Equal(t, sum, fileSHA256(t, dbPath))
			require.NoFileExists(t, filepath.Join(tgt.dir, "data"))
		})
	}
}

// openExistingSQLiteReadOnly must read the file literally at the path, and
// never create or write one.
func TestOpenExistingSQLiteReadOnly_OpensTheLiteralPath(t *testing.T) {
	root := t.TempDir()
	chdirTest(t, root)
	names := []string{"plain.db", "a#b.db", "a?b.db", "a%41.db", "a%zz.db", "a%00.db", "a b&c=d;e.db", "ü:.db", "d#1/x.db", "d?mode=rwc/x.db"}
	for i, name := range names {
		for _, path := range []string{filepath.Join(root, "abs", name), "/" + filepath.Join(root, "dbl", name), "./rel/" + name} {
			require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
			built := filepath.Join(root, "build.db")
			w, err := sql.Open("sqlite", built)
			require.NoError(t, err)
			_, err = w.Exec(fmt.Sprintf("PRAGMA user_version = %d", i+1))
			require.NoError(t, err)
			require.NoError(t, w.Close())
			require.NoError(t, os.Rename(built, path))

			db, err := openExistingSQLiteReadOnly(path)
			require.NoError(t, err)
			var v int
			require.NoError(t, db.QueryRow("PRAGMA user_version").Scan(&v), "path %q", path)
			require.Equal(t, i+1, v, "path %q opened another file", path)
			_, err = db.Exec("CREATE TABLE t (x)")
			require.ErrorContains(t, err, "readonly", "path %q lost mode=ro", path)
			require.NoError(t, db.Close())
		}
	}
}
