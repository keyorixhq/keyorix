package core

// RESTART-CHAIN-LOWS-1: the restart's own error prefix, the resume command a
// part-way failure names, the completion record and the put-back diagnosis
// (ADR-134 §4.4, §10.2 rows 9-12).

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core/storage"
)

// TestRestartChain_CheckpointFailure_RestartPrefix: a failure in step 2 of a
// restart, or of its resume, is reported as the restart's, not under the
// accept-loss prefix the shared re-seal used.
func TestRestartChain_CheckpointFailure_RestartPrefix(t *testing.T) {
	boom := errors.New("injected crash")
	f := brokenAtFive(t)
	line, digest := f.signedRestart(5)
	f.c.auditSealHook = func(s string) error {
		if s == "checkpoint" {
			return boom
		}
		return nil
	}
	_, err := f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
	require.ErrorIs(t, err, boom)
	assert.Contains(t, err.Error(), "restart-chain: write the checkpoint and the high-water mark")
	assert.NotContains(t, err.Error(), "accept-loss")

	_, err = f.c.ResumeAuditSegmentRestart(f.ctx, digest)
	require.ErrorIs(t, err, boom)
	assert.Contains(t, err.Error(), "restart-chain: write the checkpoint and the high-water mark")
	assert.NotContains(t, err.Error(), "accept-loss")
}

// TestRestartChain_StepFailure_NamesResumeDigest: a restart, or a resume,
// that stops after the record was written names the record digest to pass to
// --resume-seal, at every step from the record to the verification state, and
// that digest completes it.
func TestRestartChain_StepFailure_NamesResumeDigest(t *testing.T) {
	boom := errors.New("injected crash")
	for _, step := range []string{"record", "checkpoint", "high-water", "publish", "verify-state"} {
		t.Run(step, func(t *testing.T) {
			f := brokenAtFive(t)
			line, digest := f.signedRestart(5)
			fail := func(s string) error {
				if s == step {
					return boom
				}
				return nil
			}
			f.c.auditSealHook = fail
			_, err := f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
			require.ErrorIs(t, err, boom)
			assert.Contains(t, err.Error(), "segment restart seal #1 (record "+digest+") is unfinished")
			assert.Contains(t, err.Error(), "--resume-seal "+digest)

			if step != "record" {
				_, err = f.c.ResumeAuditSegmentRestart(f.ctx, digest)
				require.ErrorIs(t, err, boom, "the resume stops at the same step")
				assert.Contains(t, err.Error(), "--resume-seal "+digest)
			}
			f.c.auditSealHook = nil
			f.requireUnfinished(digest)
			_, err = f.c.ResumeAuditSegmentRestart(f.ctx, digest)
			require.NoError(t, err)
		})
	}
}

// restartCompletions are the descriptions of the in-chain restart completion
// events, oldest first.
func (f *restartDiff) restartCompletions() []string {
	f.t.Helper()
	action := "system.audit_chain_restart_completed"
	evs, _, err := f.c.storage.GetAuditLogs(f.ctx, &storage.AuditFilter{Action: &action, Ascending: true, PageSize: 100})
	require.NoError(f.t, err)
	var out []string
	for _, e := range evs {
		out = append(out, e.Description)
	}
	return out
}

// TestRestartChain_Completion_Recorded: a completed restart appends one
// in-chain event naming its seal and record digest and how it was completed
// (--confirm, or resumed with --resume-seal and which digest); a run that
// stops part way appends none. The chain still reads restarted.
func TestRestartChain_Completion_Recorded(t *testing.T) {
	t.Run("confirm", func(t *testing.T) {
		f := brokenAtFive(t)
		line, digest := f.signedRestart(5)
		_, err := f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
		require.NoError(t, err)
		got := f.restartCompletions()
		require.Len(t, got, 1)
		assert.Contains(t, got[0], "seal #1 (record "+digest+")")
		assert.Contains(t, got[0], "completed by restart-chain --confirm")
		assert.NotContains(t, got[0], "resume")
		f.agree(auditverify.VerdictRestarted)
	})
	t.Run("resume", func(t *testing.T) {
		f := brokenAtFive(t)
		line, digest := f.signedRestart(5)
		f.c.auditSealHook = func(s string) error {
			if s == "verify-state" {
				return errors.New("injected crash")
			}
			return nil
		}
		_, err := f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
		require.Error(t, err)
		assert.Empty(t, f.restartCompletions(), "an unfinished restart records no completion")
		f.c.auditSealHook = nil
		_, err = f.c.ResumeAuditSegmentRestart(f.ctx, digest)
		require.NoError(t, err)
		got := f.restartCompletions()
		require.Len(t, got, 1)
		assert.Contains(t, got[0], "seal #1 (record "+digest+")")
		assert.Contains(t, got[0], "resumed with restart-chain --resume-seal "+digest)
		f.agree(auditverify.VerdictRestarted)
	})
}

// TestRestartChain_CompletedThenPutBack_NotUnfinished: a completed restart
// whose verification state is later put back (an older row restored over it)
// is diagnosed as completed and put back, naming the completion event, never
// as an unfinished restart. It still reads broken, and --resume-seal certifies
// it again. A removed row is a state discontinuity instead (#6098): no resume.
func TestRestartChain_CompletedThenPutBack_NotUnfinished(t *testing.T) {
	for _, how := range []string{"older row", "row removed"} {
		t.Run(how, func(t *testing.T) {
			f := brokenAtFive(t)
			// A state row from before the restart, as a running server keeps one.
			err := f.c.updateAuditVerifyState(f.ctx, func(*auditVerifyState) *auditVerifyFailure { return nil })
			require.NoError(t, err)
			old, found, err := f.c.storage.GetSystemMetadata(f.ctx, auditVerifyStateKey)
			require.NoError(t, err)
			require.True(t, found, "the verification saved a state before the restart")
			line, digest := f.signedRestart(5)
			_, err = f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
			require.NoError(t, err)
			f.agree(auditverify.VerdictRestarted)
			if how == "older row" {
				f.exec("UPDATE system_metadata SET value = ? WHERE key = ?", old, auditVerifyStateKey)
			} else {
				f.exec("DELETE FROM system_metadata WHERE key = ?", auditVerifyStateKey)
			}

			p, err := f.c.AuditSegmentRestartUnfinished(f.ctx)
			require.NoError(t, err)
			if how == "row removed" {
				// #6098: the chain records that a state existed, so a removed
				// row is a discontinuity, not a restart to resume quietly.
				require.Nil(t, p, "a removed state row is not an unfinished restart")
				_, err = f.c.ResumeAuditSegmentRestart(f.ctx, digest)
				require.ErrorIs(t, err, ErrAuditRestartRefused)
				assert.Len(t, f.restartCompletions(), 1)
				return
			}
			require.NotNil(t, p, "the state lacks the restart: --resume-seal can certify it again")
			rep, err := f.c.AuditVerificationStatus(f.ctx)
			require.NoError(t, err)
			why := rep.StateReason + " " + rep.Reason
			t.Logf("%s: %s", rep.Status, why)
			assert.Equal(t, AuditVerifyStatusBroken, rep.Status, "%+v", rep)
			assert.Contains(t, why, "segment restart #1 (record "+digest+") completed at audit event #")
			assert.Contains(t, why, "--resume-seal "+digest)
			assert.NotContains(t, why, "is unfinished")

			_, err = f.c.ResumeAuditSegmentRestart(f.ctx, digest)
			require.NoError(t, err)
			assert.Len(t, f.restartCompletions(), 2, "the --confirm completion, then the resume")
		})
	}
}
