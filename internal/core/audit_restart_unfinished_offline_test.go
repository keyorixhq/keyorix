package core

// AUDIT-KEK-WITNESS-1 item 2 (#6169): the offline verifier (admin
// verify-audit, internal/auditverify) gives an unfinished segment restart the
// online walk's ADR-134 §4.4 diagnosis: BROKEN, its reason led by the exact
// text of auditRestartMissingProblem, so it names `restart-chain
// --resume-seal <digest>`. internal/auditverify cannot import this package;
// this differential test holds the two texts equal.

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
)

// offlineAndOnline runs both verifiers and returns the offline result and the
// online problem auditRestartMissingProblem gives for the newest record.
func (f *restartDiff) offlineAndOnline() (*auditverify.Result, string) {
	f.t.Helper()
	r, err := auditverify.Verify(f.ctx, f.offlineDB(), auditverify.Options{CheckpointKey: restartDiffKey})
	require.NoError(f.t, err)
	set, err := f.c.loadAuditSeals(f.ctx)
	require.NoError(f.t, err)
	last := set.recs[len(set.recs)-1]
	done, err := f.c.auditRestartCompletedAt(f.ctx, last)
	require.NoError(f.t, err)
	return r, auditRestartMissingProblem(last, done)
}

// unfinishedRestartWithState is unfinishedRestart on a deployment whose
// running server kept a verification state row before the restart (the drill's
// and every real deployment's shape): the crash before step 4 leaves that row,
// authentic and without the restart's accepted entry.
func unfinishedRestartWithState(t *testing.T) (*restartDiff, string) {
	t.Helper()
	f := brokenAtFive(t)
	require.NoError(t, f.c.updateAuditVerifyState(f.ctx, func(*auditVerifyState) *auditVerifyFailure { return nil }))
	line, digest := f.signedRestart(5)
	f.c.auditSealHook = func(s string) error {
		if s == "verify-state" {
			return errors.New("injected crash")
		}
		return nil
	}
	_, err := f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
	require.Error(t, err)
	f.c.auditSealHook = nil
	f.requireUnfinished(digest)
	return f, digest
}

func TestRestartUnfinished_OfflineNamesResumeSeal(t *testing.T) {
	t.Run("stopped before step 4", func(t *testing.T) {
		f, digest := unfinishedRestartWithState(t)
		r, online := f.offlineAndOnline()
		require.Contains(t, online, "is unfinished: run admin audit restart-chain --resume-seal "+digest)
		v, err := f.c.VerifyAuditChain(f.ctx)
		require.NoError(t, err)
		require.Contains(t, v.Reason, online, "fixture: the online walk reads the unfinished verdict")

		assert.Equal(t, auditverify.VerdictBroken, r.Verdict)
		assert.Equal(t, 1, r.ExitCode())
		assert.True(t, strings.HasPrefix(r.Reason, online), "offline reason must lead with the online text\n offline: %s\n online:  %s", r.Reason, online)
		t.Logf("offline: %s", r.Reason)

		// --resume-seal completes it: both read RESTARTED again.
		_, err = f.c.ResumeAuditSegmentRestart(f.ctx, digest)
		require.NoError(t, err)
		f.agree(auditverify.VerdictRestarted)
	})

	t.Run("completed, an older state row put back", func(t *testing.T) {
		f := brokenAtFive(t)
		require.NoError(t, f.c.updateAuditVerifyState(f.ctx, func(*auditVerifyState) *auditVerifyFailure { return nil }))
		old, found, err := f.c.storage.GetSystemMetadata(f.ctx, auditVerifyStateKey)
		require.NoError(t, err)
		require.True(t, found)
		line, digest := f.signedRestart(5)
		_, err = f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
		require.NoError(t, err)
		f.agree(auditverify.VerdictRestarted)
		f.exec("UPDATE system_metadata SET value = ? WHERE key = ?", old, auditVerifyStateKey)

		r, online := f.offlineAndOnline()
		require.Contains(t, online, "completed at audit event #")
		assert.Equal(t, auditverify.VerdictBroken, r.Verdict)
		assert.True(t, strings.HasPrefix(r.Reason, online), "offline reason must lead with the online text\n offline: %s\n online:  %s", r.Reason, online)
		assert.Contains(t, r.Reason, "--resume-seal "+digest)
	})

	// Narrower than the online walk on purpose (#6098): a state row that
	// existed (an in-chain event says so) and was removed keeps the offline
	// "deleted" reason; resuming there would quietly re-certify the trail.
	t.Run("completed, state row removed", func(t *testing.T) {
		f := brokenAtFive(t)
		require.NoError(t, f.c.updateAuditVerifyState(f.ctx, func(*auditVerifyState) *auditVerifyFailure { return nil }))
		line, _ := f.signedRestart(5)
		_, err := f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
		require.NoError(t, err)
		f.exec("DELETE FROM system_metadata WHERE key = ?", auditVerifyStateKey)

		r, _ := f.offlineAndOnline()
		assert.Equal(t, auditverify.VerdictBroken, r.Verdict)
		assert.Contains(t, r.Reason, "verification state row is missing")
		assert.NotContains(t, r.Reason, "--resume-seal")
	})

	// Known limit (ADR-134 §4.4): a deployment that never saved a state row.
	// Offline cannot tell it from a restart whose state is not kept at all and
	// reads RESTARTED; the online walk reads it unfinished. Pinned so a change
	// to this reading updates the ADR.
	t.Run("no state row ever", func(t *testing.T) {
		f, _ := unfinishedRestart(t)
		r, _ := f.offlineAndOnline()
		assert.Equal(t, auditverify.VerdictRestarted, r.Verdict, "%s", r.Reason)
		assert.NotContains(t, r.Reason, "--resume-seal")
	})

	t.Run("garbled state row", func(t *testing.T) {
		f, _ := unfinishedRestartWithState(t)
		f.setMeta(auditVerifyStateKey, "avs-v1.garbled")
		r, _ := f.offlineAndOnline()
		assert.Equal(t, auditverify.VerdictBroken, r.Verdict)
		assert.NotContains(t, r.Reason, "--resume-seal")
	})

	t.Run("no key: no diagnosis", func(t *testing.T) {
		f, _ := unfinishedRestartWithState(t)
		r, err := auditverify.Verify(f.ctx, f.offlineDB(), auditverify.Options{})
		require.NoError(t, err)
		assert.NotContains(t, r.Reason, "--resume-seal")
	})
}
