// audit_restart_resume_state_test.go — #6098: a verification state that was
// removed, does not authenticate or carries a discontinuity is a
// discontinuity, never an unfinished segment restart, and restart-chain
// --resume-seal refuses over it; a resume also refuses to certify a chain
// shorter than the checkpoint or high-water mark signed after the restart.
// Each case runs the real restart on SQLite and PostgreSQL
// (KEYORIX_TEST_PG_DSN).
package core

import (
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
)

// newestRestartDigest is the record digest of f's newest seal record.
func (f *restartDiff) newestRestartDigest() string {
	f.t.Helper()
	set, err := f.c.loadAuditSeals(f.ctx)
	require.NoError(f.t, err)
	require.NotEmpty(f.t, set.recs)
	return set.recs[len(set.recs)-1].digest()
}

// requireResumeRefused asserts --resume-seal digest is refused with want in
// its message and writes nothing: no new checkpoint, no completion event.
func (f *restartDiff) requireResumeRefused(digest, want string) {
	f.t.Helper()
	var before, after int64
	require.NoError(f.t, f.db.Table("audit_checkpoints").Count(&before).Error)
	done := len(f.restartCompletions())
	_, err := f.c.ResumeAuditSegmentRestart(f.ctx, digest)
	require.ErrorIs(f.t, err, ErrAuditRestartRefused)
	assert.Contains(f.t, err.Error(), want)
	f.t.Logf("refused: %v", err)
	require.NoError(f.t, f.db.Table("audit_checkpoints").Count(&after).Error)
	assert.Equal(f.t, before, after, "a refused resume signed a checkpoint")
	assert.Len(f.t, f.restartCompletions(), done, "a refused resume recorded a completion")
}

func TestRestartResume_StateDiscontinuity_NotUnfinished(t *testing.T) {
	for _, b := range olderReplicaBackends {
		for _, how := range []string{"row removed", "row removed, no marker", "row garbled", "discontinuity saved"} {
			t.Run(b.name+"/"+how, func(t *testing.T) {
				// Without a server tick before the restart no marker records
				// the row: only the completion event shows the restart saved it.
				f, _ := restartedOn(t, b, 0, purgeRestartNow, how != "row removed, no marker", nil)
				f.agree(auditverify.VerdictRestarted)
				digest := f.newestRestartDigest()
				switch how {
				case "row removed":
					f.exec("DELETE FROM system_metadata WHERE key = ?", auditVerifyStateKey)
				case "row removed, no marker":
					f.exec("DELETE FROM system_metadata WHERE key = ?", auditVerifyStateKey)
					f.c.auditVerifyGenSeen.Store(0) // a fresh process: only the chain shows the row existed
				case "row garbled":
					f.exec("UPDATE system_metadata SET value = ? WHERE key = ?", "garbled", auditVerifyStateKey)
				case "discontinuity saved":
					// A server's next save records the removal as a sticky,
					// authentic discontinuity without the restart's entry.
					f.exec("DELETE FROM system_metadata WHERE key = ?", auditVerifyStateKey)
					f.c.auditVerifyGenSeen.Store(0) // the server that saves it is a fresh process
					require.NoError(t, f.c.updateAuditVerifyState(f.ctx, func(*auditVerifyState) *auditVerifyFailure { return nil }))
					st, _, err := f.c.loadAuditVerifyStateUnobserved(f.ctx)
					require.NoError(t, err)
					require.NotNil(t, st.Discontinuity, "fixture: the saved state carries the discontinuity")
				}

				p, err := f.c.AuditSegmentRestartUnfinished(f.ctx)
				require.NoError(t, err)
				assert.Nil(t, p, "a discontinued state must not read as an unfinished restart")
				rep, err := f.c.AuditVerificationStatus(f.ctx)
				require.NoError(t, err)
				why := rep.StateReason + " " + rep.Reason
				t.Logf("%s: %s", rep.Status, why)
				assert.Equal(t, AuditVerifyStatusBroken, rep.Status)
				assert.Contains(t, why, "discontinuity")
				assert.NotContains(t, why, "--resume-seal", "the verdict must not point at a resume")

				r, err := auditverify.Verify(f.ctx, f.offlineDB(), auditverify.Options{CheckpointKey: restartDiffKey})
				require.NoError(t, err)
				assert.Equal(t, auditverify.VerdictBroken, r.Verdict, "offline: %s", r.Reason)
				assert.NotContains(t, r.Reason, "--resume-seal")

				f.requireResumeRefused(digest, "the verification state is discontinued")
				assert.Equal(t, AuditVerifyStatusBroken, mustStatus(t, f), "the refusal left the alarm in place")

				// The purge and key-change guard still refuses, naming the
				// discontinuity rather than a resume.
				err = f.c.refuseWhileAuditRestartUnfinished(f.ctx, "audit purge")
				require.ErrorIs(t, err, ErrAuditRestartUnfinished)
				assert.Contains(t, err.Error(), "audit verification state discontinuity under segment restart seal #1")
				assert.NotContains(t, err.Error(), "--resume-seal")
			})
		}
	}
}

// A completed restart whose rows certified after it lose their tail: the
// checkpoint and high-water mark signed under the current seal list name
// #head, the chain now ends one row below it. With the state put back (an
// authentic older row: "completed, then put back") the resume would sign the
// shorter chain; with the state removed it is a discontinuity (the issue's
// reproduction). Either way it refuses and writes nothing.
func TestRestartResume_TruncatedTail_Refused(t *testing.T) {
	for _, b := range olderReplicaBackends {
		for _, how := range []string{"state put back", "state put back, mark removed", "state put back, checkpoints removed", "state removed"} {
			t.Run(b.name+"/"+how, func(t *testing.T) {
				f, pre := restartedOn(t, b, 0, purgeRestartNow, true, func(f *restartDiff) { f.events(2) })
				_, _, err := f.c.WriteAuditCheckpoint(f.ctx)
				require.NoError(t, err)
				head := uint(f.head())
				f.agree(auditverify.VerdictRestarted)
				digest := f.newestRestartDigest()

				f.exec("DELETE FROM audit_events WHERE id = ?", head)
				want := "through #" + strconv.FormatUint(uint64(head), 10) + " under the current seal list"
				switch how {
				case "state removed":
					f.exec("DELETE FROM system_metadata WHERE key = ?", auditVerifyStateKey)
					want = "the verification state is discontinued"
				case "state put back, mark removed":
					f.exec("DELETE FROM system_metadata WHERE key = ?", auditHighWaterKey)
					want = "checkpoint #"
				case "state put back, checkpoints removed":
					f.exec("DELETE FROM audit_checkpoints WHERE head_id >= ?", head)
					want = "the high-water mark certifies"
				}
				if how != "state removed" {
					f.exec("UPDATE system_metadata SET value = ? WHERE key = ?", pre, auditVerifyStateKey)
					p, err := f.c.AuditSegmentRestartUnfinished(f.ctx)
					require.NoError(t, err)
					require.NotNil(t, p, "fixture: an authentic older state reads completed, then put back")
					require.NotZero(t, p.CompletedAt)
				}
				f.requireResumeRefused(digest, want)
				assert.Equal(t, AuditVerifyStatusBroken, mustStatus(t, f))
			})
		}
	}
}

func mustStatus(t *testing.T, f *restartDiff) string {
	t.Helper()
	rep, err := f.c.AuditVerificationStatus(f.ctx)
	require.NoError(t, err)
	return rep.Status
}
