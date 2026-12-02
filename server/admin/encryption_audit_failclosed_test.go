//go:build !windows

// encryption_audit_failclosed_test.go: #4720 for the encryption commands and
// runAuditedAdminAction. An audit outage refuses a state-changing encryption
// command with nothing changed; rotate-kek and migrate-provider keep their
// best-effort admin_cli row because the core key-transition record already
// gates the key change. The outage is real: a trigger on audit_events refuses
// the insert (setAuditOutage, audit_outage_helpers_test.go).
//
// Not t.Parallel(): these tests mutate package-level cobra flag vars, the
// working directory and os.Stdout.
package admin

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/encryptionops"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/spf13/cobra"
)

// setUpEncryptionCommandTarget is a deployment with key files and a migrated
// SQLite database, made by a real `admin encryption init`, with the working
// directory and configPathFlag pointing at it.
func setUpEncryptionCommandTarget(t *testing.T) (dir, dbPath string) {
	t.Helper()
	dir = t.TempDir()
	dbPath = filepath.Join(dir, "keyorix.db")
	cfgPath := writeAdminFuzzConfig(t, dir, "enabled.yaml", dbPath, true)
	chdirTest(t, dir)
	origCfg := configPathFlag
	t.Cleanup(func() { configPathFlag = origCfg })
	configPathFlag = cfgPath
	t.Setenv("KEYORIX_MASTER_PASSWORD", adminFuzzBaselinePassphrase)
	out, err := captureStdout(t, func() error { return runEncInit(nil, nil) })
	require.NoError(t, err, "bootstrap init:\n%s", out)
	return dir, dbPath
}

func readFileT(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path) // #nosec G304 -- t.TempDir() path
	require.NoError(t, err)
	return b
}

func setBoolFlag(t *testing.T, flag *bool, v bool) {
	t.Helper()
	orig := *flag
	t.Cleanup(func() { *flag = orig })
	*flag = v
}

// TestEncryptionCommands_AuditOutage_ChangeNothing is the failure test per
// command: with audit_events refusing inserts, every state-changing
// encryption command exits non-zero before its action starts, and the key
// files are byte-identical (mode included). On main each one ran its action and
// exited 0 with a printed note.
func TestEncryptionCommands_AuditOutage_ChangeNothing(t *testing.T) {
	cases := []struct {
		name    string
		prepare func(t *testing.T, dir string)
		run     func(cmd *cobra.Command, args []string) error
		// started is output the action prints once it runs.
		started string
	}{
		{name: "init", run: runEncInit, started: "Initializing encryption"},
		{name: "rotate", prepare: func(t *testing.T, _ string) { setBoolFlag(t, &encRotateConfirm, true) }, run: runEncRotate},
		{name: "upgrade-aad", run: runEncUpgradeAAD},
		{name: "fix-perms", prepare: func(t *testing.T, dir string) {
			require.NoError(t, os.Chmod(filepath.Join(dir, "dek.key"), 0o644))
		}, run: runEncFixPerms},
		{name: "auth-encryption enable", run: runAuthEnable},
		{name: "auth-encryption rotate", prepare: func(t *testing.T, _ string) { setBoolFlag(t, &authRotateConfirm, true) }, run: runAuthRotate},
		{name: "auth-encryption migrate", run: runAuthMigrate},
		{name: "migrate-provider cleanup", prepare: func(t *testing.T, dir string) {
			setBoolFlag(t, &encMPCleanupConfirm, true)
			require.NoError(t, os.WriteFile(filepath.Join(dir, "dek.key.migrate-backup.20260101T000000Z"), []byte("old wrapped dek"), 0o600))
		}, run: runEncMigrateProviderCleanup},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir, dbPath := setUpEncryptionCommandTarget(t)
			if tc.prepare != nil {
				tc.prepare(t, dir)
			}
			before := snapshotDir(t, dir)
			var rowsBefore int64
			withProbeDB(t, dbPath, func(db *gorm.DB) {
				require.NoError(t, db.Model(&models.AuditEvent{}).Count(&rowsBefore).Error)
				setAuditOutage(t, db, "")
			})

			out, err := captureStdout(t, func() error { return tc.run(nil, nil) })
			require.Error(t, err, "%s must refuse when its audit event cannot be written; output:\n%s", tc.name, out)
			require.Contains(t, err.Error(), "audit event could not be written before the action")
			require.NotContains(t, out, "✅", "the action must not have run")
			if tc.started != "" {
				require.NotContains(t, out, tc.started, "the action must not have started")
			}
			require.Equal(t, before, snapshotDir(t, dir), "%s changed a key file although its audit event was refused", tc.name)
			withProbeDB(t, dbPath, func(db *gorm.DB) {
				var n int64
				require.NoError(t, db.Model(&models.AuditEvent{}).Count(&n).Error)
				require.Equal(t, rowsBefore, n)
			})
		})
	}
}

// snapshotDir records every regular file in dir except the database and its
// lock and journal sidecars: content and mode.
func snapshotDir(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	out := map[string]string{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || strings.HasPrefix(name, "keyorix.db") || strings.HasSuffix(name, ".lock") {
			continue
		}
		info, err := e.Info()
		require.NoError(t, err)
		out[name] = info.Mode().String() + " " + hex.EncodeToString(readFileT(t, filepath.Join(dir, name)))
	}
	return out
}

// TestClearStaleSaltPending_AuditOutage_RemovesNothing: clear-stale-salt-pending
// records the removal before it happens, under both locks; an outage refuses
// it with the salt staging file in place. On main the file was removed and the
// outage was a printed note.
func TestClearStaleSaltPending_AuditOutage_RemovesNothing(t *testing.T) {
	staleSaltAfterBoot(t)
	active := keyFilesSnapshot(t, nil)
	cfg, err := loadConfig()
	require.NoError(t, err)
	withConfigDB(t, cfg, func(db *gorm.DB) { setAuditOutage(t, db, "") })

	code, out, stderr := runClearStaleSalt(t)
	require.NotZero(t, code, "stdout:\n%s\nstderr:\n%s", out, stderr)
	require.Contains(t, stderr, clearStaleSaltCmdName+" refused, nothing was removed")
	require.Contains(t, stderr, "audit event could not be written")
	require.FileExists(t, testSaltPending)
	requireFilesUnchanged(t, active, "clear-stale-salt-pending under an audit outage")

	withConfigDB(t, cfg, func(db *gorm.DB) { clearAuditOutage(t, db) })
	require.Empty(t, auditEventsNamed(t, clearStaleSaltEventType))
	code, out, stderr = runClearStaleSalt(t)
	require.Zero(t, code, "stdout:\n%s\nstderr:\n%s", out, stderr)
	require.NoFileExists(t, testSaltPending)
	require.Len(t, auditEventsNamed(t, clearStaleSaltEventType), 1)
}

// TestRotateKEK_AdminAuditOutage_KeyChangeStillRecordedByTransition pins the
// remainder #4720 keeps on purpose: rotate-kek's key change is gated on the
// core key-transition record (prepared in system_metadata before any key file
// is written), so its admin.encryption.rotate_kek row stays best effort: an
// outage of audit_events leaves the key change done, recorded by the
// transition, with a printed note and exit 0.
func TestRotateKEK_AdminAuditOutage_KeyChangeStillRecordedByTransition(t *testing.T) {
	dir, dbPath := setUpEncryptionCommandTarget(t)
	setBoolFlag(t, &encRotateKEKConfirm, true)
	t.Setenv(encryptionops.NewMasterPassphraseEnvVar, "admin-fuzz-new-pass")
	before := readFileT(t, filepath.Join(dir, "dek.key"))
	withProbeDB(t, dbPath, func(db *gorm.DB) { setAuditOutage(t, db, "admin.encryption.rotate_kek") })

	out, err := captureStdout(t, func() error { return runEncRotateKEK(nil, nil) })
	require.NoError(t, err, "output:\n%s", out)
	require.Contains(t, out, "note: could not record this action to the audit chain")
	require.NotEqual(t, before, readFileT(t, filepath.Join(dir, "dek.key")), "the DEK must be re-wrapped")
	withProbeDB(t, dbPath, func(db *gorm.DB) {
		var n int64
		require.NoError(t, db.Table("system_metadata").Where("key = ?", "audit_key_transitions").Count(&n).Error)
		require.EqualValues(t, 1, n, "the key change must be recorded by the core key-transition record")
		require.Zero(t, countEventsOfType(t, db, "admin.encryption.rotate_kek"))
	})
}

// TestMigrateProvider_AdminAuditOutage_KeyChangeStillRecordedByTransition is
// the same remainder for migrate-provider.
func TestMigrateProvider_AdminAuditOutage_KeyChangeStillRecordedByTransition(t *testing.T) {
	dir, dbPath := setUpEncryptionCommandTarget(t)
	keyFile := filepath.Join(dir, "raw.key")
	require.NoError(t, os.WriteFile(keyFile, []byte(hex.EncodeToString(bytes.Repeat([]byte{9}, crypto.KEKSize))), 0o600))
	setBoolFlag(t, &encMPConfirm, true)
	origType, origPath := encMPToType, encMPToFilePath
	t.Cleanup(func() { encMPToType, encMPToFilePath = origType, origPath })
	encMPToType, encMPToFilePath = "file", keyFile
	before := readFileT(t, filepath.Join(dir, "dek.key"))
	withProbeDB(t, dbPath, func(db *gorm.DB) { setAuditOutage(t, db, "admin.encryption.migrate_provider") })

	out, err := captureStdout(t, func() error { return runEncMigrateProvider(nil, nil) })
	require.NoError(t, err, "output:\n%s", out)
	require.Contains(t, out, "note: could not record this action to the audit chain")
	require.NotEqual(t, before, readFileT(t, filepath.Join(dir, "dek.key")), "the DEK must be re-wrapped")
	withProbeDB(t, dbPath, func(db *gorm.DB) {
		var n int64
		require.NoError(t, db.Table("system_metadata").Where("key = ?", "audit_key_transitions").Count(&n).Error)
		require.EqualValues(t, 1, n, "the key change must be recorded by the core key-transition record")
		require.Zero(t, countEventsOfType(t, db, "admin.encryption.migrate_provider"))
	})
}

// TestRotateCommands_NewerRotationProtocol_RefusedBeforeAuditWrite: the two
// DEK-rotating commands refuse a database whose recorded rotation protocol is
// newer than this binary's before their audit-first write, so the database is
// left byte-identical (INV-ENCRYPTION-rotation-protocol-never-older, which
// server/sqlite_rotation_protocol_integration_test.go checks with the real
// binaries).
func TestRotateCommands_NewerRotationProtocol_RefusedBeforeAuditWrite(t *testing.T) {
	cases := []struct {
		name    string
		confirm *bool
		run     func(cmd *cobra.Command, args []string) error
	}{
		{"rotate", &encRotateConfirm, runEncRotate},
		{"auth-encryption rotate", &authRotateConfirm, runAuthRotate},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, dbPath := setUpEncryptionCommandTarget(t)
			setBoolFlag(t, tc.confirm, true)
			withProbeDB(t, dbPath, func(db *gorm.DB) {
				require.NoError(t, db.Exec(`INSERT INTO system_metadata (key, value, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)
					ON CONFLICT(key) DO UPDATE SET value = excluded.value`, encryption.DEKRotationProtocolKey, "999").Error)
			})
			before := readFileT(t, dbPath)

			out, err := captureStdout(t, func() error { return tc.run(nil, nil) })
			require.Error(t, err, "output:\n%s", out)
			require.ErrorIs(t, err, encryption.ErrRotationProtocolTooOld)
			require.Equal(t, before, readFileT(t, dbPath), "a refused rotation must leave the database file unchanged")
		})
	}
}
