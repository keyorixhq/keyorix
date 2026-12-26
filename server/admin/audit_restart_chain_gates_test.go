package admin

// The gates of `admin audit restart-chain` that the planner-level tests in
// audit_restart_chain_test.go skip (they call restartChain directly): the
// storage refusals and --force through runRestartChain, the recovery-key
// check, and the plan with a SQLite witness file present.

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/recoverykey"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	storelib "github.com/keyorixhq/keyorix/internal/storage/store"
)

// useRestartChainConfig points the command at a config file holding storage.
func (e *restartChainEnv) useRestartChainConfig(t *testing.T, storage string) {
	t.Helper()
	p := filepath.Join(filepath.Dir(e.dbPath), "keyorix.yaml")
	require.NoError(t, os.WriteFile(p, []byte("storage:\n"+storage), 0o600))
	old := configPathFlag
	t.Cleanup(func() { configPathFlag = old })
	configPathFlag = p
}

// stdinRecoveryKey feeds key on stdin, as the operator pipes it.
func stdinRecoveryKey(t *testing.T, key string) {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	old := os.Stdin
	t.Cleanup(func() { os.Stdin = old; _ = r.Close() })
	os.Stdin = r
	_, err = w.WriteString(key + "\n")
	require.NoError(t, err)
	require.NoError(t, w.Close())
}

func TestRestartChain_Command_StorageRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		storage func(dbPath string) string
		want    string
	}{
		"encryption disabled": {func(p string) string {
			return "  type: local\n  database:\n    path: " + p + "\n  encryption:\n    enabled: false\n"
		}, "storage.encryption is not enabled"},
		"remote": {func(string) string { return "  type: remote\n  encryption:\n    enabled: true\n" }, `storage.type is "remote"`},
	} {
		t.Run(name, func(t *testing.T) {
			e := newRestartChainEnv(t)
			e.forge(t, 5)
			restartChainSetFlags(5)
			e.useRestartChainConfig(t, tc.storage(e.dbPath))
			err := runRestartChain(restartChainCmd, nil)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
			e.unchanged(t)
		})
	}
}

// TestRestartChain_Command_ForceRefused: with the exclusive lock not taken
// and --force given, runRestartChain refuses after the lock attempt and
// writes nothing.
func TestRestartChain_Command_ForceRefused(t *testing.T) {
	e := newRestartChainEnv(t)
	e.forge(t, 5)
	restartChainSetFlags(5)
	e.useRestartChainConfig(t, "  type: local\n  database:\n    path: "+e.dbPath+"\n  encryption:\n    enabled: true\n")
	calls := stubLockSeams(t, func(*config.Config) error { return nil })
	forceFlag = true
	oldBypass, oldKind := lockBypass, lockBypassKind
	t.Cleanup(func() { lockBypass, lockBypassKind = oldBypass, oldKind })
	stdinRecoveryKey(t, "any-key")

	err := runRestartChain(restartChainCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--force is refused")
	assert.Contains(t, *calls, "acquire", "the refusal comes after the lock attempt --force bypassed")
	e.unchanged(t)
}

// TestRestartChain_RecoveryKey_MustMatch: a key that is not the install's
// current recovery key is refused with nothing written, an install without a
// recovery key is refused, and the current key returns its generation.
func TestRestartChain_RecoveryKey_MustMatch(t *testing.T) {
	e := newRestartChainEnv(t)
	e.forge(t, 5)
	st := storelib.NewLocalStorage(e.db)
	ctx := context.Background()

	_, err := restartRecoveryKeyGeneration(ctx, st, repairRowTestRecoveryKey)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no recovery key has been generated")

	require.NoError(t, st.SetRecoveryKeyRecord(ctx, &models.RecoveryKeyRecord{KeyHash: recoverykey.Hash(repairRowTestRecoveryKey), KeyVersion: 3}))
	_, err = restartRecoveryKeyGeneration(ctx, st, "not-the-recovery-key")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "the recovery key does not match: nothing was written")
	gen, err := restartRecoveryKeyGeneration(ctx, st, repairRowTestRecoveryKey)
	require.NoError(t, err)
	assert.Equal(t, 3, gen)
	e.unchanged(t)
}

// TestRestartChain_WitnessPresent_RollbackCheckWitness: with the SQLite
// witness file present the plan needs no acknowledgement and records
// rollback_check witness.
func TestRestartChain_WitnessPresent_RollbackCheckWitness(t *testing.T) {
	e := newRestartChainEnv(t)
	var head models.AuditEvent
	require.NoError(t, e.db.Order("id DESC").First(&head).Error)
	cp := &auditverify.Checkpoint{ChainedEvents: int64(head.ID), HeadID: uint64(head.ID), HeadHash: head.EntryHash, KeyVersion: "v1", DeploymentID: restartChainTestDep}
	_, err := auditverify.WriteWitnessIfHigher(witnessPathForDatabase(e.dbPath), auditverify.EncodeHighWater(cp, auditverify.SignCheckpoint(cp, acceptLossTestKey)))
	require.NoError(t, err)
	e.forge(t, 5)
	restartChainSetFlags(5)
	restartChainNoAnchorAck = false

	out, err := e.run(t)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "re-run with --confirm --plan", "planned, nothing written without --confirm")
	assert.Contains(t, out, "rollback check: witness")
	e.unchanged(t)
}
