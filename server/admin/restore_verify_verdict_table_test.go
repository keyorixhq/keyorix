package admin

// INFOSEC-AUDIT-VERIFY-1 row 39, AUDIT D3 and ASBUILT-1 decision 2(a): the
// verification `admin restore` runs on the archive's audit chain inside its
// load transaction, before install (verifyArchiveChainBeforeInstall), refuses
// only BROKEN; VALID, REPAIRED, SEALED, RESTARTED and INDETERMINATE are
// reported and pass. A check without the checkpoint key is refused unless
// --forensic-keyless-verify, which still refuses BROKEN. Each verdict is
// produced by the real write path and read through a transaction on the
// database, as the load reads it, under the KEK-derived checkpoint key, so a
// widened check (any non-VALID verdict refuses) or a narrowed one (BROKEN or
// keyless passes) goes red. SQLite and, with KEYORIX_TEST_PG_DSN, PostgreSQL;
// RESTARTED on SQLite only (the restart-chain fixture is SQLite-only; its
// PostgreSQL leg is internal/auditverify restart_test.go). Not t.Parallel():
// chdir, process env and package flags.

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/encryption"
)

// restoreVerdictKey sets up the key files and passphrase the restore unlocks
// with, and returns its config. The derived checkpoint key replaces
// acceptLossTestKey for the test, so the shared repair-row and restart-chain
// fixtures sign under the key the restore holds.
func restoreVerdictKey(t *testing.T) *config.Config {
	t.Helper()
	const pass = "test-passphrase-1234"
	t.Setenv("KEYORIX_MASTER_PASSWORD", pass)
	dir := t.TempDir()
	chdirTest(t, dir)
	encCfg := config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}
	svc := encryption.NewService(&encCfg, dir)
	require.NoError(t, svc.Initialize(pass))
	key, _, ok := svc.AuditCheckpointKey()
	require.True(t, ok, "the KEK-derived audit checkpoint key must be available")
	key = append([]byte(nil), key...)
	svc.Shutdown()

	origKey, origPass := acceptLossTestKey, restorePassphrase
	acceptLossTestKey, restorePassphrase = key, &passphraseOnce{}
	t.Cleanup(func() { acceptLossTestKey, restorePassphrase = origKey, origPass })

	cfg := &config.Config{}
	cfg.Storage.Encryption = encCfg
	return cfg
}

// verifyBeforeInstall runs the restore's pre-install verification on db
// inside a transaction, as the load does, with key as the checkpoint key
// (nil: not derived) and --forensic-keyless-verify set to forensic.
func verifyBeforeInstall(t *testing.T, cfg *config.Config, typ string, db *gorm.DB, key []byte, forensic bool) (string, error) {
	t.Helper()
	orig := restoreForensicKeylessVerify
	restoreForensicKeylessVerify = forensic
	t.Cleanup(func() { restoreForensicKeylessVerify = orig })
	backend := auditverify.BackendSQLite
	if typ == "postgres" {
		backend = auditverify.BackendPostgres
	}
	return captureStdout(t, func() error {
		return db.Transaction(func(tx *gorm.DB) error {
			_, err := verifyArchiveChainInTx(tx, backend, cfg, key)
			return err
		})
	})
}

func requireRestoreVerdict(t *testing.T, want auditverify.Verdict, out string, err error) {
	t.Helper()
	assert.Contains(t, out, "verify-audit on the restored database: "+string(want))
	if want != auditverify.VerdictBroken {
		require.NoError(t, err, "a %s archive must be restored: %s", want, out)
		return
	}
	require.Error(t, err, "a BROKEN archive must be refused")
	assert.True(t, isRestoreChainRefusal(err), "BROKEN must be a chain refusal (recorded as audit-chain): %v", err)
	assert.Contains(t, err.Error(), "refusing to restore: the archive's audit chain is BROKEN")
	assert.Contains(t, err.Error(), "nothing was installed")
}

func TestAdminRestore_PreInstallVerifyRefusesOnlyBroken(t *testing.T) {
	cfg := restoreVerdictKey(t)
	// Each case turns the repair-row fixture (rows 1..10 checkpointed, 11
	// and 12 after it) into one verdict.
	cases := []struct {
		name  string
		want  auditverify.Verdict
		build func(t *testing.T, e *repairRowEnv)
	}{
		{"valid", auditverify.VerdictValid, func(*testing.T, *repairRowEnv) {}},
		{"broken", auditverify.VerdictBroken, func(t *testing.T, e *repairRowEnv) { e.modify(t, 5) }},
		{"repaired", auditverify.VerdictRepaired, func(t *testing.T, e *repairRowEnv) {
			orig := e.modify(t, 5)
			repairRowSetFlags(e.writeJSON(t, orig), 5)
			repairRowConfirm = true
			_, err := captureStdout(t, func() error { return e.run(t, repairRowTestRecoveryKey) })
			require.NoError(t, err)
		}},
		{"sealed", auditverify.VerdictSealed, func(t *testing.T, e *repairRowEnv) {
			require.NoError(t, e.db.Exec("DELETE FROM audit_events WHERE id = 4").Error)
			c := core.NewKeyorixCore(e.st)
			c.SetAuditCheckpointKey(acceptLossTestKey, "v1")
			plan, err := c.PlanAuditLossAcceptance(context.Background(), core.AuditLossRequest{BrokenIDs: []uint{5}, Operator: "ops", OSUser: "keyorix",
				Reason: "INC-39", Evidence: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"})
			require.NoError(t, err)
			_, err = c.AcceptAuditLoss(context.Background(), plan)
			require.NoError(t, err)
		}},
		{"indeterminate", auditverify.VerdictIndeterminate, func(t *testing.T, e *repairRowEnv) {
			// No signed checkpoint at all: a property of the archive, printed,
			// not refused (ASBUILT-1 2(a)).
			require.NoError(t, e.db.Exec("DELETE FROM audit_checkpoints").Error)
			require.NoError(t, e.db.Exec("DELETE FROM system_metadata WHERE key = 'audit_checkpoint_highwater'").Error)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repairRowBackends(t, func(t *testing.T, e *repairRowEnv) {
				tc.build(t, e)
				out, err := verifyBeforeInstall(t, cfg, e.typ, e.db, acceptLossTestKey, false)
				requireRestoreVerdict(t, tc.want, out, err)
			})
		})
	}

	t.Run("restarted/sqlite", func(t *testing.T) {
		e := newRestartChainEnv(t)
		e.forge(t, 5)
		_, err := e.confirm(t, 5)
		require.NoError(t, err)
		out, err := verifyBeforeInstall(t, cfg, "local", e.db, acceptLossTestKey, false)
		requireRestoreVerdict(t, auditverify.VerdictRestarted, out, err)
	})

	// Keyless: the checkpoint key could not be derived.
	t.Run("keyless refused without the flag", func(t *testing.T) {
		repairRowBackends(t, func(t *testing.T, e *repairRowEnv) {
			out, err := verifyBeforeInstall(t, cfg, e.typ, e.db, nil, false)
			require.Error(t, err, "a keyless check must be refused: %s", out)
			assert.True(t, isRestoreChainRefusal(err), "%v", err)
			assert.Contains(t, err.Error(), "the audit-checkpoint key could not be derived")
			assert.Contains(t, err.Error(), "--forensic-keyless-verify")
			assert.NotContains(t, out, "verify-audit on the restored database:", "refused before the walk")
		})
	})
	t.Run("keyless with --forensic-keyless-verify passes a clean chain", func(t *testing.T) {
		repairRowBackends(t, func(t *testing.T, e *repairRowEnv) {
			out, err := verifyBeforeInstall(t, cfg, e.typ, e.db, nil, true)
			require.NoError(t, err, out)
			assert.Contains(t, out, "--forensic-keyless-verify is in effect")
			assert.Contains(t, out, "[keyless]")
		})
	})
	t.Run("keyless with --forensic-keyless-verify still refuses BROKEN", func(t *testing.T) {
		repairRowBackends(t, func(t *testing.T, e *repairRowEnv) {
			e.modify(t, 5) // the row no longer hashes to its stored hash, key or not
			out, err := verifyBeforeInstall(t, cfg, e.typ, e.db, nil, true)
			requireRestoreVerdict(t, auditverify.VerdictBroken, out, err)
		})
	})
}
