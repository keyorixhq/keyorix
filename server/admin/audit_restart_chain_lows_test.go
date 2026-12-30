package admin

// RESTART-CHAIN-LOWS-1 on SQLite and PostgreSQL: the real restart-chain plan,
// --confirm and --resume-seal under the checkpoint key the install's
// passphrase derives, with a step failed by a database trigger the way
// scripts/drills/restart-chain.sh fails it (ADR-134 §4.4, §10.2 rows 9-12).

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const lowsRestartDep = "dep-restart-lows"

// lowsRunRestartChain is restartChain on e's source after the lock, the key
// derivation and the recovery-key check, with the current flags.
func (e *raEnv) lowsRunRestartChain(t *testing.T) (string, error) {
	t.Helper()
	id, err := restartChainFlags()
	if err != nil {
		return "", err
	}
	id.RecoveryKeyGeneration = 1
	configPathFlag = e.srcCfgPath
	cfg, err := loadConfig()
	require.NoError(t, err)
	db, witness, err := openRestartChainDB(cfg)
	require.NoError(t, err)
	defer db.Close() //nolint:errcheck
	return captureStdout(t, func() error {
		return restartChain(context.Background(), db, e.ckptKey, restartChainTarget{st: e.st, kid: e.keyVersion(t), witness: witness}, id)
	})
}

// lowsPlannedRestart binds the trail to a deployment, certifies 9 events,
// rewrites the 5th behind keyorix's back and runs the restart plan. It
// leaves the flags set for --confirm --plan <the printed digest>.
func (e *raEnv) lowsPlannedRestart(t *testing.T) {
	t.Helper()
	e.lowsPlannedRestartThen(t, nil)
}

// lowsPlannedRestartThen is lowsPlannedRestart running beforeForge after the
// checkpoint, on the intact chain.
func (e *raEnv) lowsPlannedRestartThen(t *testing.T, beforeForge func()) {
	t.Helper()
	ctx := context.Background()
	ok := true
	require.NoError(t, e.st.LogAuditEvent(ctx, &models.AuditEvent{EventType: "secret.read", Description: "event", Success: &ok,
		ActorType: "user", EventTime: time.Now().UTC().Truncate(time.Second)}))
	e.events(t, 2)
	require.NoError(t, e.st.LogAuditEvent(ctx, &models.AuditEvent{EventType: "system.audit_deployment_bound",
		Description: "audit trail bound to this deployment (deployment " + lowsRestartDep + ")", Success: &ok,
		ActorType: "user", EventTime: time.Now().UTC().Truncate(time.Second)}))
	e.events(t, 5)
	require.NoError(t, e.st.SetSystemMetadata(ctx, auditverify.DeploymentIDKey, lowsRestartDep))
	e.checkpoint(t)
	if beforeForge != nil {
		beforeForge()
	}

	raw := e.srcDB(t)
	var ids []uint
	require.NoError(t, raw.Model(&models.AuditEvent{}).Order("id").Pluck("id", &ids).Error)
	require.GreaterOrEqual(t, len(ids), 9)
	require.NoError(t, raw.Exec("UPDATE audit_events SET description = ? WHERE id = ?", "forged", ids[4]).Error)

	resetRestartChainFlags(t)
	restartChainSetFlags(uint64(ids[4]))
	out, err := e.lowsRunRestartChain(t)
	require.Error(t, err, "the plan run writes nothing")
	m := restartPlanDigestRE.FindStringSubmatch(out)
	require.Len(t, m, 2, out)
	restartChainConfirm, restartChainPlanDigest = true, m[1]
}

// lowsFailStep makes the database refuse step's write behind keyorix's back:
// "checkpoint" the step-2 checkpoint row, "verify-state" the step-4
// verification state. The returned func drops the trigger.
func (e *raEnv) lowsFailStep(t *testing.T, step string) func() {
	t.Helper()
	raw := e.srcDB(t)
	exec := func(sql string) { require.NoError(t, raw.Exec(sql).Error, sql) }
	pg := e.backend == "postgres"
	switch {
	case step == "checkpoint" && pg:
		exec(`CREATE FUNCTION lows_crash_fn() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN RAISE EXCEPTION 'injected crash'; END $f$`)
		exec(`CREATE TRIGGER lows_crash BEFORE INSERT ON audit_checkpoints FOR EACH ROW EXECUTE FUNCTION lows_crash_fn()`)
		return func() {
			exec(`DROP TRIGGER lows_crash ON audit_checkpoints`)
			exec(`DROP FUNCTION lows_crash_fn()`)
		}
	case step == "checkpoint":
		exec(`CREATE TRIGGER lows_crash BEFORE INSERT ON audit_checkpoints BEGIN SELECT RAISE(ABORT, 'injected crash'); END`)
		return func() { exec(`DROP TRIGGER lows_crash`) }
	case step == "verify-state" && pg:
		exec(`CREATE FUNCTION lows_crash_fn() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN IF NEW.key = 'audit_verification_state' THEN RAISE EXCEPTION 'injected crash'; END IF; RETURN NEW; END $f$`)
		exec(`CREATE TRIGGER lows_crash BEFORE INSERT OR UPDATE ON system_metadata FOR EACH ROW EXECUTE FUNCTION lows_crash_fn()`)
		return func() {
			exec(`DROP TRIGGER lows_crash ON system_metadata`)
			exec(`DROP FUNCTION lows_crash_fn()`)
		}
	case step == "verify-state":
		exec(`CREATE TRIGGER lows_crash_i BEFORE INSERT ON system_metadata WHEN NEW.key = 'audit_verification_state' BEGIN SELECT RAISE(ABORT, 'injected crash'); END`)
		exec(`CREATE TRIGGER lows_crash_u BEFORE UPDATE ON system_metadata WHEN NEW.key = 'audit_verification_state' BEGIN SELECT RAISE(ABORT, 'injected crash'); END`)
		return func() {
			exec(`DROP TRIGGER lows_crash_i`)
			exec(`DROP TRIGGER lows_crash_u`)
		}
	}
	t.Fatalf("no injected failure for step %q", step)
	return nil
}

// TestRestartChain_StepTwoFailure_RestartPrefix: a restart whose checkpoint
// write fails reports the failure as restart-chain's, never under the
// accept-loss prefix (on --confirm and on --resume-seal).
func TestRestartChain_StepTwoFailure_RestartPrefix(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		e.lowsPlannedRestart(t)
		drop := e.lowsFailStep(t, "checkpoint")
		out, err := e.lowsRunRestartChain(t)
		require.Error(t, err, out)
		t.Logf("confirm: %v", err)
		assert.Contains(t, err.Error(), "restart-chain: write the checkpoint and the high-water mark")
		assert.NotContains(t, err.Error(), "accept-loss")

		p, perr := e.c.AuditSegmentRestartUnfinished(context.Background())
		require.NoError(t, perr)
		require.NotNil(t, p, "the record was written: the restart is unfinished")
		resetRestartChainFlags(t)
		restartChainRecoveryKey, restartChainResumeSeal = "-", p.Digest
		out, err = e.lowsRunRestartChain(t)
		require.Error(t, err, out)
		t.Logf("resume: %v", err)
		assert.Contains(t, err.Error(), "restart-chain: write the checkpoint and the high-water mark")
		assert.NotContains(t, err.Error(), "accept-loss")

		drop()
		out, err = e.lowsRunRestartChain(t)
		require.NoError(t, err, out)
		assert.Contains(t, out, "Resumed: segment restart seal #1")
		resetRestartChainFlags(t)
	})
}

// TestRestartChain_StepFailure_PrintsResumeCommand: a --confirm or a
// --resume-seal whose checkpoint (step 2) or verification state (step 4)
// write fails prints the exact command that completes the restart, and that
// command completes it.
func TestRestartChain_StepFailure_PrintsResumeCommand(t *testing.T) {
	for _, step := range []string{"checkpoint", "verify-state"} {
		t.Run(step, func(t *testing.T) {
			raRun(t, func(t *testing.T, e *raEnv) {
				e.lowsPlannedRestart(t)
				drop := e.lowsFailStep(t, step)
				out, err := e.lowsRunRestartChain(t)
				require.Error(t, err, out)
				t.Logf("confirm: %v", err)
				p, perr := e.c.AuditSegmentRestartUnfinished(context.Background())
				require.NoError(t, perr)
				require.NotNil(t, p, "the record was written: the restart is unfinished")
				cmd := "keyorix-server admin audit restart-chain --config " + e.srcCfgPath + " --recovery-key - --resume-seal " + p.Digest + " < recovery.key"
				assert.Contains(t, err.Error(), cmd)
				assert.NotContains(t, err.Error(), "<the record digest")

				resetRestartChainFlags(t)
				restartChainRecoveryKey, restartChainResumeSeal = "-", p.Digest
				out, err = e.lowsRunRestartChain(t)
				require.Error(t, err, out)
				t.Logf("resume: %v", err)
				assert.Contains(t, err.Error(), cmd, "a failed resume prints the same command")

				drop()
				out, err = e.lowsRunRestartChain(t)
				require.NoError(t, err, out)
				assert.Contains(t, out, "Resumed: segment restart seal #1")
				resetRestartChainFlags(t)
			})
		})
	}
}

// lowsRestartCompletions are the descriptions of the in-chain restart
// completion events, oldest first.
func (e *raEnv) lowsRestartCompletions(t *testing.T) []string {
	t.Helper()
	action := "system.audit_chain_restart_completed"
	evs, _, err := e.st.GetAuditLogs(context.Background(), &corestorage.AuditFilter{Action: &action, Ascending: true, PageSize: 100})
	require.NoError(t, err)
	var out []string
	for _, ev := range evs {
		out = append(out, ev.Description)
	}
	return out
}

// TestRestartChain_Resume_Recorded: --confirm records its completion, and a
// --resume-seal that completes an unfinished restart records that it was
// resumed and with which digest.
func TestRestartChain_Resume_Recorded(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		e.lowsPlannedRestart(t)
		drop := e.lowsFailStep(t, "verify-state")
		out, err := e.lowsRunRestartChain(t)
		require.Error(t, err, out)
		drop()
		assert.Empty(t, e.lowsRestartCompletions(t), "an unfinished restart records no completion")

		p, err := e.c.AuditSegmentRestartUnfinished(context.Background())
		require.NoError(t, err)
		require.NotNil(t, p)
		resetRestartChainFlags(t)
		restartChainRecoveryKey, restartChainResumeSeal = "-", p.Digest
		out, err = e.lowsRunRestartChain(t)
		require.NoError(t, err, out)
		resetRestartChainFlags(t)
		got := e.lowsRestartCompletions(t)
		require.Len(t, got, 1, "the resume is recorded")
		t.Logf("recorded: %s", got[0])
		assert.Contains(t, got[0], "seal #1 (record "+p.Digest+")")
		assert.Contains(t, got[0], "resumed with restart-chain --resume-seal "+p.Digest)

		rep, err := e.c.AuditVerificationStatus(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "restarted", string(rep.Status), "%+v", rep)
	})
}

// TestRestartChain_CompletedThenPutBack_NotUnfinished: after a completed
// restart, the verification state row a server saved before it is put back.
// The command and the status name the completed restart and its completion
// event, not an unfinished one, and --resume-seal certifies it again. (A
// removed row is a discontinuity, never resumable: #6098, internal/core
// TestRestartResume_StateDiscontinuity_NotUnfinished.)
func TestRestartChain_CompletedThenPutBack_NotUnfinished(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		var old string
		e.lowsPlannedRestartThen(t, func() {
			e.c.SetAuditIncrementalVerification(time.Hour, core.DefaultAuditFullVerificationSegments)
			_, err := e.c.RunAuditVerificationTick(context.Background())
			require.NoError(t, err)
			var found bool
			old, found, err = e.st.GetSystemMetadata(context.Background(), "audit_verification_state")
			require.NoError(t, err)
			require.True(t, found, "fixture: the tick saved a verification state before the restart")
		})
		out, err := e.lowsRunRestartChain(t)
		require.NoError(t, err, out)
		resetRestartChainFlags(t)
		require.NoError(t, e.st.SetSystemMetadata(context.Background(), "audit_verification_state", old))

		p, err := e.c.AuditSegmentRestartUnfinished(context.Background())
		require.NoError(t, err)
		require.NotNil(t, p)
		rep, err := e.c.AuditVerificationStatus(context.Background())
		require.NoError(t, err)
		why := rep.StateReason + " " + rep.Reason
		assert.Equal(t, "broken", string(rep.Status), "%+v", rep)
		assert.Contains(t, why, "(record "+p.Digest+") completed at audit event #")
		assert.NotContains(t, why, "is unfinished")

		restartChainSetFlags(9)
		out, err = e.lowsRunRestartChain(t)
		require.Error(t, err, out)
		t.Logf("new restart: %v", err)
		assert.Contains(t, err.Error(), "completed at audit event #")
		assert.Contains(t, err.Error(), "--resume-seal "+p.Digest)
		assert.NotContains(t, err.Error(), "is unfinished")

		resetRestartChainFlags(t)
		restartChainRecoveryKey, restartChainResumeSeal = "-", p.Digest
		out, err = e.lowsRunRestartChain(t)
		require.NoError(t, err, out)
		resetRestartChainFlags(t)
		assert.Len(t, e.lowsRestartCompletions(t), 2)
	})
}
