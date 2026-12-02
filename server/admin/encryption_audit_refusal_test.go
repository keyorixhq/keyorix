//go:build !windows

// encryption_audit_refusal_test.go: the encryption commands write their audit
// event inside internal/encryptionops (encryptionops.WithAuditFirst), after the
// operation's own refusal checks and before its first write. A command
// encryptionops refuses records nothing; an audit outage refuses every one of
// them, rotate-kek and migrate-provider included, with the keys untouched.
//
// Not t.Parallel(): these tests mutate package-level cobra flag vars, the
// working directory and os.Stdout.
package admin

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/encryptionops"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/spf13/cobra"
)

// encryptionWriteCommand is one state-changing `admin encryption` command with
// the flags that take it past its own --confirm/argument checks.
type encryptionWriteCommand struct {
	name    string
	prepare func(t *testing.T, dir string)
	run     func(cmd *cobra.Command, args []string) error
	// passphraseChecked: the command checks the master passphrase before its
	// first write (not init, whose key creation is the check; not cleanup,
	// which needs none).
	passphraseChecked bool
}

func encryptionWriteCommands() []encryptionWriteCommand {
	rotateKEK := func(t *testing.T, _ string) {
		setBoolFlag(t, &encRotateKEKConfirm, true)
		t.Setenv(encryptionops.NewMasterPassphraseEnvVar, "admin-fuzz-new-pass")
	}
	return []encryptionWriteCommand{
		{name: "init", run: runEncInit},
		{name: "rotate", prepare: func(t *testing.T, _ string) { setBoolFlag(t, &encRotateConfirm, true) }, run: runEncRotate, passphraseChecked: true},
		{name: "upgrade-aad", run: runEncUpgradeAAD, passphraseChecked: true},
		{name: "fix-perms", prepare: func(t *testing.T, dir string) {
			require.NoError(t, os.Chmod(filepath.Join(dir, "dek.key"), 0o644))
		}, run: runEncFixPerms, passphraseChecked: true},
		{name: "rotate-kek", prepare: rotateKEK, run: runEncRotateKEK, passphraseChecked: true},
		{name: "migrate-provider", prepare: prepareMigrateProviderToFile, run: runEncMigrateProvider, passphraseChecked: true},
		{name: "migrate-provider cleanup", prepare: func(t *testing.T, dir string) {
			setBoolFlag(t, &encMPCleanupConfirm, true)
			require.NoError(t, os.WriteFile(filepath.Join(dir, "dek.key.migrate-backup.20260101T000000Z"), []byte("old wrapped dek"), 0o600))
		}, run: runEncMigrateProviderCleanup},
		{name: "auth-encryption enable", run: runAuthEnable, passphraseChecked: true},
		{name: "auth-encryption rotate", prepare: func(t *testing.T, _ string) { setBoolFlag(t, &authRotateConfirm, true) }, run: runAuthRotate, passphraseChecked: true},
		{name: "auth-encryption migrate", run: runAuthMigrate, passphraseChecked: true},
	}
}

// prepareMigrateProviderToFile points migrate-provider at a raw-key file
// provider in dir.
func prepareMigrateProviderToFile(t *testing.T, dir string) {
	t.Helper()
	keyFile := filepath.Join(dir, "raw.key")
	require.NoError(t, os.WriteFile(keyFile, []byte(hex.EncodeToString(bytes.Repeat([]byte{9}, crypto.KEKSize))), 0o600))
	setBoolFlag(t, &encMPConfirm, true)
	origType, origPath := encMPToType, encMPToFilePath
	t.Cleanup(func() { encMPToType, encMPToFilePath = origType, origPath })
	encMPToType, encMPToFilePath = "file", keyFile
}

func auditRowCount(t *testing.T, dbPath string) int64 {
	t.Helper()
	var n int64
	withProbeDB(t, dbPath, func(db *gorm.DB) {
		require.NoError(t, db.Model(&models.AuditEvent{}).Count(&n).Error)
	})
	return n
}

// TestEncryptionCommands_RefusedByEncryptionops_WriteNoAuditRows: a command
// that internal/encryptionops refuses before its first write leaves the audit
// chain as it was. Two refusals every command meets: another process holds the
// key directory's exclusive lock (a live server), and a wrong master
// passphrase. On main the admin tree wrote the event before calling
// encryptionops, so each refusal left the event and its `_failed` row behind
// for an action that never started.
func TestEncryptionCommands_RefusedByEncryptionops_WriteNoAuditRows(t *testing.T) {
	refusals := []struct {
		name string
		// onlyPassphraseChecked limits the refusal to the commands that check
		// the passphrase before their first write.
		onlyPassphraseChecked bool
		apply                 func(t *testing.T, dir string)
	}{
		{name: "key lock held", apply: func(t *testing.T, dir string) {
			cfg, err := loadConfig()
			require.NoError(t, err)
			holder := encryption.NewService(&cfg.Storage.Encryption, dir)
			require.NoError(t, holder.AcquireExclusiveKeyLock())
			t.Cleanup(holder.Shutdown)
		}},
		{name: "wrong passphrase", onlyPassphraseChecked: true, apply: func(t *testing.T, _ string) {
			t.Setenv("KEYORIX_MASTER_PASSWORD", adminFuzzWrongPassphrase)
		}},
	}
	for _, refusal := range refusals {
		for _, tc := range encryptionWriteCommands() {
			if refusal.onlyPassphraseChecked && !tc.passphraseChecked {
				continue
			}
			t.Run(refusal.name+"/"+tc.name, func(t *testing.T) {
				dir, dbPath := setUpEncryptionCommandTarget(t)
				if tc.prepare != nil {
					tc.prepare(t, dir)
				}
				refusal.apply(t, dir)
				before := snapshotDir(t, dir)
				rowsBefore := auditRowCount(t, dbPath)

				out, err := captureStdout(t, func() error { return tc.run(nil, nil) })
				require.Error(t, err, "%s must be refused; output:\n%s", tc.name, out)
				require.NotContains(t, err.Error(), "audit event could not be written", "the refusal must be encryptionops', not an audit failure")
				require.Equal(t, before, snapshotDir(t, dir), "%s changed a key file although it was refused", tc.name)
				require.Equal(t, rowsBefore, auditRowCount(t, dbPath),
					"%s was refused before its first write (%v) but wrote audit rows", tc.name, err)
			})
		}
	}
}

// TestRotateKEKAndMigrateProvider_AuditOutage_KeysUntouched: rotate-kek and
// migrate-provider now write their admin_cli event first too, so an audit
// outage refuses them with the wrapped DEK and the salt untouched and no key
// transition prepared. On main they changed the key, printed a note and exited
// 0 (their row was best effort).
func TestRotateKEKAndMigrateProvider_AuditOutage_KeysUntouched(t *testing.T) {
	for _, tc := range encryptionWriteCommands() {
		if tc.name != "rotate-kek" && tc.name != "migrate-provider" {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			dir, dbPath := setUpEncryptionCommandTarget(t)
			tc.prepare(t, dir)
			before := snapshotDir(t, dir)
			rowsBefore := auditRowCount(t, dbPath)
			withProbeDB(t, dbPath, func(db *gorm.DB) { setAuditOutage(t, db, "") })

			out, err := captureStdout(t, func() error { return tc.run(nil, nil) })
			require.Error(t, err, "%s must refuse when its audit event cannot be written; output:\n%s", tc.name, out)
			require.Contains(t, err.Error(), "audit event could not be written before the action")
			require.Equal(t, before, snapshotDir(t, dir), "%s changed a key file although its audit event was refused", tc.name)
			withProbeDB(t, dbPath, func(db *gorm.DB) {
				var n int64
				require.NoError(t, db.Table("system_metadata").Where("key = ?", "audit_key_transitions").Count(&n).Error)
				require.Zero(t, n, "no key transition may be prepared")
			})
			require.Equal(t, rowsBefore, auditRowCount(t, dbPath))
		})
	}
}

// TestRotateKEKAndMigrateProvider_RecordedBeforeKeyChange: with the audit
// chain healthy, each command leaves exactly one success event of its own and
// no `_failed` row.
func TestRotateKEKAndMigrateProvider_RecordedBeforeKeyChange(t *testing.T) {
	events := map[string]string{
		"rotate-kek":       "admin.encryption.rotate_kek",
		"migrate-provider": "admin.encryption.migrate_provider",
	}
	for _, tc := range encryptionWriteCommands() {
		eventType, ok := events[tc.name]
		if !ok {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			dir, dbPath := setUpEncryptionCommandTarget(t)
			tc.prepare(t, dir)
			before := readFileT(t, filepath.Join(dir, "dek.key"))

			out, err := captureStdout(t, func() error { return tc.run(nil, nil) })
			require.NoError(t, err, "output:\n%s", out)
			require.NotEqual(t, before, readFileT(t, filepath.Join(dir, "dek.key")), "the DEK must be re-wrapped")
			withProbeDB(t, dbPath, func(db *gorm.DB) {
				require.EqualValues(t, 1, countEventsOfType(t, db, eventType))
				require.Zero(t, countEventsOfType(t, db, eventType+"_failed"))
			})
		})
	}
}
