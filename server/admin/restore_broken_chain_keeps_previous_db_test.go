// restore_broken_chain_keeps_previous_db_test.go pins INFOSEC-VERIFY-1 row 39
// (AUDIT-TEST-TAILS-1 item 2), as AUDIT D3 changed it: `admin restore
// --overwrite-existing --replace-existing-data` of an archive whose audit
// chain is BROKEN is refused before install, exit 1: the working deployment it
// would have replaced stays in place with its own key files, its only change
// the admin.restore_refused (audit-chain) row, and nothing is moved aside. Until AUDIT D3 the archive was installed first
// and the operator had to move <db>.pre-restore-<ts> back. The VALID leg is
// the control: the same fixture without the modified row is installed (exit
// 0), so the refusal comes from the verdict and nothing else. Driven through
// Execute, as the binary runs. SQLite. Not t.Parallel(): package-level cobra
// flag vars and chdir.
package admin

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage"
)

// runRestoreWithArgs runs `admin restore --input archive extra...` through
// Execute and returns the exit code, stdout and stderr.
func runRestoreWithArgs(t *testing.T, archive string, extra ...string) (code int, stdout, stderr string) {
	t.Helper()
	// cobra keeps a flag's value across Execute calls.
	t.Cleanup(func() {
		_ = restoreCmd.Flags().Set("overwrite-existing", "false")
		_ = restoreCmd.Flags().Set("replace-existing-data", "false")
	})
	args := append([]string{"restore", "--config", configPathFlag, "--input", archive}, extra...)
	stderr = captureStderr(t, func() {
		stdout, _ = captureStdout(t, func() error {
			code = Execute(args)
			return nil
		})
	})
	return code, stdout, stderr
}

func TestAdminRestore_BrokenChainRefusedBeforeInstall_KeepsLiveDB_SQLite(t *testing.T) {
	for _, tc := range []struct {
		name     string
		tamper   bool
		wantCode int
		verdict  string
	}{
		{"valid chain (control)", false, 0, "VALID"},
		{"broken chain", true, 1, "BROKEN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetBackupRestoreFlags(t)
			require.NoError(t, i18n.InitializeForTesting())
			t.Setenv("KEYORIX_MASTER_PASSWORD", populatedTargetPassphrase)

			chainBackupSource(t, func(dir string) string {
				return writeBackupRestoreTestConfig(t, dir, filepath.Join(dir, "secrets.db"))
			}, tc.tamper)
			archive := filepath.Join(t.TempDir(), "src-backup.tar.gz")
			code, stdout, stderr := runBackupWithArgs(t, archive)
			require.Equal(t, 0, code, "backup must be taken (it only warns on a broken chain); stdout:\n%s\nstderr:\n%s", stdout, stderr)

			// The target: a working deployment with its own rows and keys.
			dstDir := t.TempDir()
			chdirTest(t, dstDir)
			initTargetKeys(t, dstDir)
			dbPath := filepath.Join(dstDir, "secrets.db")
			configPathFlag = writeBackupRestoreTestConfig(t, dstDir, dbPath)
			dstCfg, err := loadConfig()
			require.NoError(t, err)
			dstSt, err := storage.NewStorageFactory().CreateStorage(dstCfg)
			require.NoError(t, err)
			dstDB, err := storage.OpenGormDB(dstCfg)
			require.NoError(t, err)
			tgt := seedDeploymentRows(t, dstDB, dstDir, "dst")
			closeGormDB(dstDB)
			closeTestStorage(dstSt)
			for _, suffix := range []string{"-wal", "-shm"} {
				_, statErr := os.Stat(dbPath + suffix)
				require.True(t, os.IsNotExist(statErr), "the target must be fully checkpointed before it is fingerprinted")
			}
			oldDBSum := fileSHA256(t, dbPath)
			oldKeys := readKeyFiles(t, dstDir)

			code, stdout, stderr = runRestoreWithArgs(t, archive, "--overwrite-existing", "--replace-existing-data")
			require.Equal(t, tc.wantCode, code, "stdout:\n%s\nstderr:\n%s", stdout, stderr)
			require.Contains(t, stdout, "verify-audit on the restored database: "+tc.verdict, "stdout:\n%s", stdout)
			kept, err := filepath.Glob(filepath.Join(dstDir, "*.pre-restore-*"))
			require.NoError(t, err)

			if tc.tamper {
				require.Contains(t, stderr, "refusing to restore: the archive's audit chain is BROKEN", "stderr:\n%s", stderr)
				// Nothing installed, nothing moved aside: the live pair is untouched.
				require.Empty(t, kept, "a refused restore moves nothing aside")
				// The live database's one change is the refusal it records.
				withConfigDB(t, dstCfg, func(db *gorm.DB) {
					rows := refusalRows(t, db)
					require.Len(t, rows, 1, "the refusal must be recorded in the live audit chain")
					require.Contains(t, rows[0].Description, "("+restoreRefusalAuditChain+")")
				})
				for name, want := range oldKeys {
					got, rerr := os.ReadFile(filepath.Join(dstDir, name)) // #nosec G304 -- test temp dir
					require.NoError(t, rerr)
					require.Equal(t, want, got, "the live key file %s must be untouched", name)
				}
				requireTargetUsable(t, dstCfg, tgt, "dst")
				return
			}

			// The control installs, and keeps the replaced pair beside it.
			require.NotContains(t, stderr, "refusing to restore", "stderr:\n%s", stderr)
			var keptDB []string
			for _, k := range kept {
				if strings.HasPrefix(k, dbPath+".pre-restore-") && !strings.HasSuffix(k, "-wal") && !strings.HasSuffix(k, "-shm") {
					keptDB = append(keptDB, k)
				}
			}
			require.Len(t, keptDB, 1, "the replaced database must be kept as exactly one <db>.pre-restore-<ts>: %v", kept)
			require.Equal(t, oldDBSum, fileSHA256(t, keptDB[0]), "the kept database must be byte-identical to the one the restore replaced")
			require.NotEqual(t, oldDBSum, fileSHA256(t, dbPath), "test premise: the archive's database was installed")
			ts := keptDB[0][len(dbPath+".pre-restore-"):]
			restoreKeptPair(t, dstDir, dbPath, keptDB[0], ts, oldKeys)
			requireTargetUsable(t, dstCfg, tgt, "dst")
		})
	}
}

// restoreKeptPair moves the kept database and key files back over the restored
// ones, the operator's way back after a refused restore.
func restoreKeptPair(t *testing.T, dir, dbPath, keptDB, ts string, keys map[string][]byte) {
	t.Helper()
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Remove(dbPath + suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if err := os.Rename(keptDB+suffix, dbPath+suffix); err != nil && (suffix == "" || !errors.Is(err, os.ErrNotExist)) {
			t.Fatal(err)
		}
	}
	for name := range keys {
		require.NoError(t, os.Rename(filepath.Join(dir, name+".pre-restore-"+ts), filepath.Join(dir, name)))
	}
}
