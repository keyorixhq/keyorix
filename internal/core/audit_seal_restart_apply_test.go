package core

// Segment restart writes (ADR-134 §4.4, §10.2 rows 9-16): the record planned
// by the offline verifier and signed the way the admin command signs it,
// written through ApplyAuditSegmentRestart with the local store's writer, and
// read back by both verifiers (restartDiff.agree).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// signedRestart plans a restart of f's broken chain (expect: the first broken
// id) and returns the signed seal line and its record digest.
func (f *restartDiff) signedRestart(expect uint64) (line, digest string) {
	f.t.Helper()
	p, err := auditverify.PlanRestart(f.ctx, f.offlineDB(), auditverify.Options{CheckpointKey: restartDiffKey}, expect)
	require.NoError(f.t, err)
	p.RollbackCheck = "none"
	rec := p.Record(auditverify.RestartIdentity{At: time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC), Operator: "ops", Approver: "sec",
		OSUser: "root", Host: "host1", Reason: "row changed, no original", Evidence: restartDiffEvid, RecoveryKeyGeneration: 1})
	require.NotNil(f.t, rec)
	payload, err := json.Marshal(rec)
	require.NoError(f.t, err)
	sum := sha256.Sum256(payload)
	return auditverify.SignSealLine(payload, restartDiffKey, "v1"), hex.EncodeToString(sum[:])
}

func (f *restartDiff) writer() AuditSegmentRestartWriter {
	ls := f.c.storage.(*store.LocalStorage)
	return func(ctx context.Context, w AuditSegmentRestartWrite) (uint, error) {
		return ls.AppendAuditSegmentRestart(ctx, &store.AuditSegmentRestart{OldSeals: w.OldSeals, OldFound: w.OldFound, NewSeals: w.NewSeals,
			DeploymentID: w.DeploymentID, Segment: w.Segment, RecordDigest: w.RecordDigest, At: w.At})
	}
}

// brokenAtFive is newRestartDiff(5) certified at #9, then row 5 changed with
// no original: BROKEN, first break #5.
func brokenAtFive(t *testing.T) *restartDiff {
	t.Helper()
	return brokenAtFiveOn(t, olderReplicaBackends[0])
}

// brokenAtFiveOn is brokenAtFive on backend b.
func brokenAtFiveOn(t *testing.T, b olderReplicaBackend) *restartDiff {
	f := newRestartDiffOn(t, b, 5)
	_, _, err := f.c.WriteAuditCheckpoint(f.ctx)
	require.NoError(t, err)
	f.exec("UPDATE audit_events SET description = ? WHERE id = 5", "forged")
	f.agree(auditverify.VerdictBroken)
	return f
}

// requireUnfinished asserts the S2 reading: BROKEN online and offline, the
// online reason naming the --resume-seal digest.
func (f *restartDiff) requireUnfinished(digest string) {
	f.t.Helper()
	p, err := f.c.AuditSegmentRestartUnfinished(f.ctx)
	require.NoError(f.t, err)
	require.NotNil(f.t, p, "the restart must read unfinished")
	assert.Equal(f.t, digest, p.Digest)
	rep, err := f.c.AuditVerificationStatus(f.ctx)
	require.NoError(f.t, err)
	assert.Equal(f.t, AuditVerifyStatusBroken, rep.Status, "an unfinished restart reads broken: %+v", rep)
	assert.Contains(f.t, rep.StateReason+" "+rep.Reason, "is unfinished: run admin audit restart-chain --resume-seal "+digest)
}

func TestRestartChain_ModifiedRowNoOriginal_Restarted(t *testing.T) {
	f := brokenAtFive(t)
	line, digest := f.signedRestart(5)
	res, err := f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
	require.NoError(t, err)
	assert.Equal(t, 1, res.Seq)
	assert.Equal(t, digest, res.Digest)
	assert.Equal(t, 2, res.Segment)
	assert.Equal(t, uint(10), res.GenesisID)
	assert.Equal(t, uint(5), res.FirstBreak)
	require.NotNil(t, res.Checkpoint)
	assert.Equal(t, uint(10), res.Checkpoint.HeadID, "the checkpoint covers the genesis row")
	assert.Empty(t, res.AnchorPath+res.AnchorProblem, "publication is off")

	f.agree(auditverify.VerdictRestarted)
	p, err := f.c.AuditSegmentRestartUnfinished(f.ctx)
	require.NoError(t, err)
	assert.Nil(t, p, "a complete restart is not unfinished")
	rep, err := f.c.AuditVerificationStatus(f.ctx)
	require.NoError(t, err)
	assert.Equal(t, "restarted", rep.Status)

	// The server carries on appending: still RESTARTED.
	f.events(2)
	f.agree(auditverify.VerdictRestarted)

	// Nothing to resume, and a second write of the same line is refused.
	_, err = f.c.ResumeAuditSegmentRestart(f.ctx, digest)
	require.ErrorIs(t, err, ErrAuditRestartRefused)
	_, err = f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
	require.ErrorIs(t, err, ErrAuditRestartRefused)
}

func TestRestartChain_ApplyRefusals(t *testing.T) {
	t.Run("chain head moved since the plan", func(t *testing.T) {
		f := brokenAtFive(t)
		line, _ := f.signedRestart(5)
		f.events(1)
		_, err := f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
		require.ErrorIs(t, err, ErrAuditRestartRefused)
		assert.Contains(t, err.Error(), "the chain changed since the plan")
		f.agree(auditverify.VerdictBroken)
	})
	t.Run("record signed under another key", func(t *testing.T) {
		f := brokenAtFive(t)
		line, _ := f.signedRestart(5)
		f.c.SetAuditCheckpointKey([]byte("another-checkpoint-key-32-bytes!"), "v1")
		_, err := f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
		require.ErrorIs(t, err, ErrAuditRestartRefused)
		assert.Contains(t, err.Error(), "not signed under the current checkpoint key")
	})
	t.Run("deployment row names another id", func(t *testing.T) {
		f := brokenAtFive(t)
		line, _ := f.signedRestart(5)
		f.setMeta(auditDeploymentIDKey, "dep-other")
		_, err := f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
		require.ErrorIs(t, err, ErrAuditRestartRefused)
		assert.Contains(t, err.Error(), "audit_deployment_id row")
	})
}

// TestRestartChain_CrashAtEachStep_ReadsBrokenThenResumes is §10.2 rows 9,
// 10 and 12: a crash before step 1 writes nothing; a crash after it, before
// the state, leaves the restart unfinished (BROKEN, naming the digest), and
// --resume-seal completes it.
func TestRestartChain_CrashAtEachStep_ReadsBrokenThenResumes(t *testing.T) {
	boom := errors.New("injected crash")
	t.Run("plan", func(t *testing.T) {
		f := brokenAtFive(t)
		line, _ := f.signedRestart(5)
		f.c.auditSealHook = func(s string) error {
			if s == "plan" {
				return boom
			}
			return nil
		}
		_, err := f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
		require.ErrorIs(t, err, boom)
		_, found, err := f.c.storage.GetSystemMetadata(f.ctx, auditSealsKey)
		require.NoError(t, err)
		assert.False(t, found, "nothing was written")
		assert.Equal(t, uint64(9), f.head())
		f.agree(auditverify.VerdictBroken)
	})
	for _, step := range []string{"record", "checkpoint", "high-water", "publish"} {
		t.Run(step, func(t *testing.T) {
			f := brokenAtFive(t)
			line, digest := f.signedRestart(5)
			f.c.auditSealHook = func(s string) error {
				if s == step {
					return boom
				}
				return nil
			}
			_, err := f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
			require.ErrorIs(t, err, boom)
			f.c.auditSealHook = nil
			f.requireUnfinished(digest)

			// Row 16: a new restart over an intact new segment is refused.
			_, err = f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
			require.ErrorIs(t, err, ErrAuditRestartRefused)
			// Row 13: a wrong digest is refused.
			_, err = f.c.ResumeAuditSegmentRestart(f.ctx, restartDiffPlan)
			require.ErrorIs(t, err, ErrAuditRestartRefused)

			res, err := f.c.ResumeAuditSegmentRestart(f.ctx, digest)
			require.NoError(t, err)
			assert.Equal(t, digest, res.Digest)
			f.agree(auditverify.VerdictRestarted)
		})
	}
}

// TestRestartChain_ServerAppendsWhileUnfinished_ResumeCompletes is §10.2
// rows 12 and 17: rows a server appended after step 1 are certified by the
// resume.
func TestRestartChain_ServerAppendsWhileUnfinished_ResumeCompletes(t *testing.T) {
	f := brokenAtFive(t)
	line, digest := f.signedRestart(5)
	f.c.auditSealHook = func(s string) error {
		if s == "record" {
			return errors.New("injected crash")
		}
		return nil
	}
	_, err := f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
	require.Error(t, err)
	f.c.auditSealHook = nil
	f.events(3)
	f.requireUnfinished(digest)

	res, err := f.c.ResumeAuditSegmentRestart(f.ctx, digest)
	require.NoError(t, err)
	assert.Equal(t, uint(13), res.Checkpoint.HeadID, "the resume certifies the rows appended in between")
	assert.Zero(t, res.GenesisID, "the resume did not write the genesis row")
	r, _ := f.agree(auditverify.VerdictRestarted)
	assert.Equal(t, int64(14), r.ChainedEvents, "13 certified, then the completion event #14")
}

// TestRestartChain_UnfinishedWithBrokenNewSegment_RestartAllowed is §10.2
// rows 14 and 15: the resume refuses a broken new segment; a new restart over
// it is allowed and completes.
func TestRestartChain_UnfinishedWithBrokenNewSegment_RestartAllowed(t *testing.T) {
	f := brokenAtFive(t)
	line, digest := f.signedRestart(5)
	f.c.auditSealHook = func(s string) error {
		if s == "record" {
			return errors.New("injected crash")
		}
		return nil
	}
	_, err := f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
	require.Error(t, err)
	f.c.auditSealHook = nil
	f.events(3)
	f.exec("UPDATE audit_events SET description = ? WHERE id = 12", "forged again")

	p, err := f.c.AuditSegmentRestartUnfinished(f.ctx)
	require.NoError(t, err)
	require.NotNil(t, p)
	assert.True(t, p.NewSegmentBroken)
	_, err = f.c.ResumeAuditSegmentRestart(f.ctx, digest)
	require.ErrorIs(t, err, ErrAuditRestartRefused)
	assert.Contains(t, err.Error(), "segment 2 is broken")

	line2, digest2 := f.signedRestart(12)
	res, err := f.c.ApplyAuditSegmentRestart(f.ctx, line2, f.writer())
	require.NoError(t, err)
	assert.Equal(t, 2, res.Seq)
	assert.Equal(t, 3, res.Segment)
	assert.Equal(t, digest2, res.Digest)
	f.agree(auditverify.VerdictRestarted)
}

// TestRestartChain_ServerStateSaveWhileUnfinished_StaysUnfinished: a server
// that saves the verification state under every seal while the restart is
// unfinished (no state row before it, so nothing marks the save as older)
// does not complete it; the resume still writes step 4.
func TestRestartChain_ServerStateSaveWhileUnfinished_StaysUnfinished(t *testing.T) {
	f := brokenAtFive(t)
	f.exec("DELETE FROM system_metadata WHERE key = ?", auditVerifyStateKey)
	line, digest := f.signedRestart(5)
	f.c.auditSealHook = func(s string) error {
		if s == "publish" {
			return errors.New("injected crash")
		}
		return nil
	}
	_, err := f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
	require.Error(t, err)
	f.c.auditSealHook = nil
	require.NoError(t, f.c.updateAuditVerifyState(f.ctx, func(*auditVerifyState) *auditVerifyFailure { return nil }))
	f.requireUnfinished(digest)

	_, err = f.c.ResumeAuditSegmentRestart(f.ctx, digest)
	require.NoError(t, err)
	f.agree(auditverify.VerdictRestarted)
}
