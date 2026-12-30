package admin

// `admin audit restart-chain --confirm` and `--resume-seal` (ADR-134 §4.4,
// AUDIT-RESTART-CMD-2) against a real SQLite store: the plan run's digest
// confirmed, the restart written through the core, and the chain read back
// by the offline verifier (RESTARTED, exit 7). The server's status after a
// restart is checked in internal/core (audit_seal_restart_apply_test.go): a
// core here cannot be bound to the trail's deployment id as a server must be,
// and the server does not load one yet (DEPLOYBIND-2).

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/recoverykey"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	storelib "github.com/keyorixhq/keyorix/internal/storage/store"
)

var restartPlanDigestRE = regexp.MustCompile(`Plan digest: ([0-9a-f]{64})`)

// confirm runs the plan, then --confirm with the printed digest.
func (e *restartChainEnv) confirm(t *testing.T, expect uint64) (string, error) {
	t.Helper()
	restartChainSetFlags(expect)
	out, err := e.run(t)
	require.Error(t, err, "the plan run writes nothing")
	m := restartPlanDigestRE.FindStringSubmatch(out)
	require.Len(t, m, 2, out)
	restartChainConfirm, restartChainPlanDigest = true, m[1]
	t.Cleanup(func() { restartChainConfirm, restartChainPlanDigest = false, "" })
	return e.run(t)
}

// offline is the offline verifier's verdict under the test key.
func (e *restartChainEnv) offline(t *testing.T) *auditverify.Result {
	t.Helper()
	db, err := auditverify.OpenSQLiteReadOnlyInPlace(e.dbPath)
	require.NoError(t, err)
	defer db.Close() //nolint:errcheck
	r, err := auditverify.Verify(context.Background(), db, auditverify.Options{CheckpointKey: acceptLossTestKey, WitnessPath: witnessPathForDatabase(e.dbPath)})
	require.NoError(t, err)
	return r
}

func (e *restartChainEnv) seals(t *testing.T) []*auditverify.Seal {
	t.Helper()
	var row models.SystemMetadata
	require.NoError(t, e.db.Where("key = ?", "audit_seals").First(&row).Error)
	recs, err := auditverify.ParseSeals(row.Value)
	require.NoError(t, err)
	return recs
}

func TestRestartChain_Confirm_ModifiedRowNoOriginal_Restarted(t *testing.T) {
	e := newRestartChainEnv(t)
	e.forge(t, 5)
	out, err := e.confirm(t, 5)
	require.NoError(t, err)
	assert.Contains(t, out, "Restarted: segment restart seal #1")
	assert.Contains(t, out, "closed segment 1 (#1..#9) and opened segment 2")
	assert.Contains(t, out, "genesis row: audit event #10")
	assert.Contains(t, out, "certifies 10 events through #10")
	assert.Contains(t, out, "exits 7 (RESTARTED)")
	assert.NotContains(t, out, "WARNING")

	r := e.offline(t)
	require.Equal(t, auditverify.VerdictRestarted, r.Verdict, r.Reason)
	assert.Equal(t, 7, r.ExitCode())

	recs := e.seals(t)
	require.Len(t, recs, 1)
	assert.Equal(t, auditverify.SealKindRestart, recs[0].Kind)
	assert.Equal(t, "ops-oncall", recs[0].Operator)
	assert.Equal(t, "sec-officer", recs[0].Approver)
	assert.Equal(t, "none", recs[0].RollbackCheck)

	t.Run("a second run finds nothing to restart", func(t *testing.T) {
		restartChainConfirm, restartChainPlanDigest = false, ""
		_, err := e.run(t)
		require.ErrorIs(t, err, auditverify.ErrRestartRefused)
		assert.Len(t, e.seals(t), 1)
	})
}

// TestRestartChain_RecordsRecoveryKeyGeneration: after a recovery-key
// rotation the record holds the current generation.
func TestRestartChain_RecordsRecoveryKeyGeneration(t *testing.T) {
	e := newRestartChainEnv(t)
	st := storelib.NewLocalStorage(e.db)
	ctx := context.Background()
	require.NoError(t, st.SetRecoveryKeyRecord(ctx, &models.RecoveryKeyRecord{KeyHash: recoverykey.Hash("old-recovery-key"), KeyVersion: 1}))
	require.NoError(t, st.SetRecoveryKeyRecord(ctx, &models.RecoveryKeyRecord{KeyHash: recoverykey.Hash(repairRowTestRecoveryKey), KeyVersion: 2}))
	_, err := restartRecoveryKeyGeneration(ctx, st, "old-recovery-key")
	require.Error(t, err, "the rotated-out key is refused")
	gen, err := restartRecoveryKeyGeneration(ctx, st, repairRowTestRecoveryKey)
	require.NoError(t, err)
	e.recoveryGen = gen
	e.forge(t, 5)
	_, err = e.confirm(t, 5)
	require.NoError(t, err)
	recs := e.seals(t)
	require.Len(t, recs, 1)
	assert.Equal(t, 2, recs[0].RecoveryKeyGeneration)
}

// TestRestartChain_UnfinishedThenResume: a restart stopped before its
// verification state (the database refuses the step-4 write) reads BROKEN
// naming the digest; a new restart is refused (§10.2 row 16), a wrong digest
// is refused (row 13), --resume-seal completes it (row 12), certifying the
// rows written in between (row 17). (Removing the state row of a completed
// restart is a discontinuity instead, #6098.)
func TestRestartChain_UnfinishedThenResume(t *testing.T) {
	e := newRestartChainEnv(t)
	e.forge(t, 5)
	for _, op := range []string{"INSERT", "UPDATE"} {
		require.NoError(t, e.db.Exec(`CREATE TRIGGER crash_`+op+` BEFORE `+op+` ON system_metadata WHEN NEW.key = 'audit_verification_state' BEGIN SELECT RAISE(ABORT, 'injected crash'); END`).Error)
	}
	_, err := e.confirm(t, 5)
	require.Error(t, err, "step 4 fails")
	for _, op := range []string{"INSERT", "UPDATE"} {
		require.NoError(t, e.db.Exec(`DROP TRIGGER crash_`+op).Error)
	}
	digest := e.seals(t)[0].Digest()
	ok := true
	require.NoError(t, storelib.NewLocalStorage(e.db).LogAuditEvent(context.Background(), &models.AuditEvent{EventType: "secret.read",
		Description: "written while unfinished", Success: &ok, ActorType: "user"}))

	restartChainConfirm, restartChainPlanDigest = false, ""
	_, err = e.run(t)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is unfinished and its segment 2 walks cleanly; complete it with --resume-seal "+digest)

	resetRestartChainFlags(t)
	restartChainRecoveryKey, restartChainResumeSeal = "-", restartDiffWrongDigest
	t.Cleanup(func() { restartChainResumeSeal = "" })
	_, err = e.run(t)
	require.ErrorIs(t, err, core.ErrAuditRestartRefused)
	assert.Contains(t, err.Error(), "not "+restartDiffWrongDigest)

	restartChainResumeSeal = digest
	out, err := e.run(t)
	require.NoError(t, err)
	assert.Contains(t, out, "Resumed: segment restart seal #1")
	// #10 is the genesis row, #11 the row written while unfinished, #12 the
	// resume's completion event (the stopped --confirm run appended none).
	assert.Contains(t, out, "certifies 11 events through #11")
	assert.Contains(t, out, "completion recorded: audit event #12")
	r := e.offline(t)
	require.Equal(t, auditverify.VerdictRestarted, r.Verdict, r.Reason)
	assert.Equal(t, int64(12), r.ChainedEvents)

	_, err = e.run(t)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no segment restart is unfinished")
}

const restartDiffWrongDigest = "3333333333333333333333333333333333333333333333333333333333333333"

// TestRestartChain_AnchorPublicationFails_WarnsAndStands is §10.2 row 11: a
// publication failure is a WARNING; the restart stands.
func TestRestartChain_AnchorPublicationFails_WarnsAndStands(t *testing.T) {
	e := newRestartChainEnv(t)
	e.anchorDir = filepath.Join(t.TempDir(), "not-a-dir")
	require.NoError(t, os.WriteFile(e.anchorDir, []byte("x"), 0o600))
	e.forge(t, 5)
	out, err := e.confirm(t, 5)
	require.NoError(t, err)
	assert.Contains(t, out, "WARNING: the new checkpoint was NOT published to "+e.anchorDir)
	assert.Contains(t, out, "admin audit export-checkpoint --output")
	r := e.offline(t)
	require.Equal(t, auditverify.VerdictRestarted, r.Verdict, r.Reason)
}

// TestRestartChain_ResumeSealFlags: --resume-seal takes a digest and no plan
// flags.
func TestRestartChain_ResumeSealFlags(t *testing.T) {
	resetRestartChainFlags(t)
	t.Cleanup(func() { restartChainResumeSeal = "" })
	restartChainRecoveryKey, restartChainResumeSeal = "-", "abc"
	_, err := restartChainFlags()
	require.ErrorContains(t, err, "64-hex-digit record digest")
	restartChainResumeSeal, restartChainConfirm = restartDiffWrongDigest, true
	_, err = restartChainFlags()
	require.ErrorContains(t, err, "drop --confirm")
	restartChainConfirm = false
	_, err = restartChainFlags()
	require.NoError(t, err, "operator, approver, reason and evidence are not needed to resume")
}
