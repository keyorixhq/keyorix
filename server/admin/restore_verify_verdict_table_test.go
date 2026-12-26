package admin

// INFOSEC-AUDIT-VERIFY-1 row 39: `admin restore` fails its automatic
// post-install verify-audit (runVerifyRestoredAudit) only on BROKEN; VALID,
// REPAIRED, SEALED, RESTARTED and INDETERMINATE are reported and pass. Each
// verdict is produced by the real write path and read by the real verifier
// under the KEK-derived checkpoint key, derived the way the restore derives
// it (KEYORIX_MASTER_PASSWORD, key files in the working directory), so a
// widened check (any non-VALID verdict fails) or a narrowed one (BROKEN
// passes) goes red. SQLite and, with KEYORIX_TEST_PG_DSN, PostgreSQL through
// verifyRestoredAuditPostgres; RESTARTED on SQLite only (the restart-chain
// fixture is SQLite-only; its PostgreSQL leg is internal/auditverify
// restart_test.go). Not t.Parallel(): chdir, process env and package flags.

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/encryption"
)

// restoreVerdictKey sets up the key files and passphrase the restore's
// automatic verify-audit unlocks with, and returns its config. The derived
// checkpoint key replaces acceptLossTestKey for the test, so the shared
// repair-row and restart-chain fixtures sign under the key the restore holds.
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

// verifyRestored runs the restore's automatic verify-audit on db as restore
// does for its backend.
func verifyRestored(t *testing.T, cfg *config.Config, typ, dbPath, dsn string) (string, error) {
	t.Helper()
	if typ == "postgres" {
		pg := *cfg
		pg.Storage.Type = "postgres"
		pg.Storage.Database.DSN = dsn
		return captureStdout(t, func() error { return verifyRestoredAuditPostgres(&pg) })
	}
	return captureStdout(t, func() error { return verifyRestoredAudit(cfg, dbPath) })
}

func requireRestoreVerdict(t *testing.T, want auditverify.Verdict, out string, err error) {
	t.Helper()
	assert.NotContains(t, out, "could not derive the audit-checkpoint key", "test premise: the key was derived")
	assert.Contains(t, out, "verify-audit on the restored database: "+string(want))
	if want != auditverify.VerdictBroken {
		require.NoError(t, err, "a %s restore must pass: %s", want, out)
		return
	}
	require.Error(t, err, "a BROKEN restore must fail")
	var ec *exitCodeError
	require.True(t, errors.As(err, &ec), "BROKEN must carry an exit code: %v", err)
	assert.Equal(t, 1, ec.code)
	assert.Contains(t, err.Error(), "the restored database failed automatic audit-chain verification (BROKEN) -- do not trust this restore")
}

func TestAdminRestore_VerifyFailsOnlyOnBroken(t *testing.T) {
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
			// Nothing signed is left: the key is supplied but authenticates nothing.
			require.NoError(t, e.db.Exec("DELETE FROM audit_checkpoints").Error)
			require.NoError(t, e.db.Exec("DELETE FROM system_metadata WHERE key = 'audit_checkpoint_highwater'").Error)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repairRowBackends(t, func(t *testing.T, e *repairRowEnv) {
				tc.build(t, e)
				out, err := verifyRestored(t, cfg, e.typ, e.dbPath, e.dsn)
				requireRestoreVerdict(t, tc.want, out, err)
			})
		})
	}

	t.Run("restarted/sqlite", func(t *testing.T) {
		e := newRestartChainEnv(t)
		e.forge(t, 5)
		_, err := e.confirm(t, 5)
		require.NoError(t, err)
		out, err := verifyRestored(t, cfg, "local", e.dbPath, "")
		requireRestoreVerdict(t, auditverify.VerdictRestarted, out, err)
	})
}
