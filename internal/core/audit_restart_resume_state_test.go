// audit_restart_resume_state_test.go — #6098: a verification state that is
// missing, garbled or discontinued is not an unfinished restart, and a resume
// never certifies fewer rows than a checkpoint or high-water mark under the
// current seal list. Real restart (ApplyAuditSegmentRestart) on SQLite and
// PostgreSQL.
package core

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func (f *restartDiff) sealCount() int {
	f.t.Helper()
	val, _, err := f.c.storage.GetSystemMetadata(f.ctx, auditSealsKey)
	require.NoError(f.t, err)
	recs, err := parseAuditSeals(val)
	require.NoError(f.t, err)
	return len(recs)
}

// A completed restart, then a server tick (the state carries its marker),
// then the state row deleted or garbled by a writer without the key: the
// discontinuity alarm stands; it is not an unfinished restart, and a resume
// is refused rather than accepting the discontinuity with no record of it.
func TestRestartResume_StateDiscontinuity_NotUnfinished(t *testing.T) {
	for name, tamper := range map[string]func(f *restartDiff){
		"state row deleted": func(f *restartDiff) {
			f.exec("DELETE FROM system_metadata WHERE key = ?", auditVerifyStateKey)
		},
		"state row garbled": func(f *restartDiff) { f.setMeta(auditVerifyStateKey, "garbled") },
	} {
		for _, b := range olderReplicaBackends {
			t.Run(name+"/"+b.name, func(t *testing.T) {
				f, _ := restartedOn(t, b, 0, purgeRestartNow, true, func(f *restartDiff) {
					f.events(2)
					_, _, err := f.c.WriteAuditCheckpointIncremental(f.ctx)
					require.NoError(t, err)
				})
				p, err := f.c.AuditSegmentRestartUnfinished(f.ctx)
				require.NoError(t, err)
				require.Nil(t, p, "precondition: the restart is complete")
				tamper(f)
				_, err = f.c.RunAuditVerificationTick(f.ctx) // a server's next tick loads the state
				require.NoError(t, err)

				p, err = f.c.AuditSegmentRestartUnfinished(f.ctx)
				require.NoError(t, err)
				assert.Nil(t, p, "a discontinued state is not an unfinished restart")
				rep, err := f.c.AuditVerificationStatus(f.ctx)
				require.NoError(t, err)
				assert.NotContains(t, rep.Reason+rep.StateReason+rep.NotProvenReason, "unfinished")
				assert.NotEqual(t, AuditVerifyStatusRestarted, rep.Status, "the discontinuity alarm stands: %s %s", rep.Reason, rep.StateReason)
				f.t.Logf("status %s: %s | %s", rep.Status, rep.Reason, rep.StateReason)

				_, err = f.c.ResumeAuditSegmentRestart(f.ctx, f.lastRestartDigest())
				require.ErrorIs(t, err, ErrAuditRestartRefused)
				assert.Contains(t, err.Error(), "a resume never accepts quietly")
				assert.Equal(t, 1, f.sealCount())
			})
		}
	}
}

// An unfinished restart (an older state row put back over the completed one,
// #6112's case) whose current segment lost its certified tail: the resume
// refuses instead of certifying the lower count.
func TestRestartResume_TruncatedTail_Refused(t *testing.T) {
	for _, b := range olderReplicaBackends {
		t.Run(b.name, func(t *testing.T) {
			var head uint
			f, pre := restartedOn(t, b, 0, purgeRestartNow, true, func(f *restartDiff) {
				f.events(2)
				cp, _, err := f.c.WriteAuditCheckpoint(f.ctx)
				require.NoError(t, err)
				head = cp.HeadID
			})
			require.NotEmpty(t, pre, "precondition: a state row from before the restart")
			f.exec("DELETE FROM audit_events WHERE id = ?", head)
			f.setMeta(auditVerifyStateKey, pre)

			p, err := f.c.AuditSegmentRestartUnfinished(f.ctx)
			require.NoError(t, err)
			require.NotNil(t, p, "precondition: the restart reads unfinished")
			_, err = f.c.ResumeAuditSegmentRestart(f.ctx, p.Digest)
			require.ErrorIs(t, err, ErrAuditRestartRefused)
			assert.Contains(t, err.Error(), "a resume never certifies fewer rows")
			var n int64
			require.NoError(t, f.db.Model(&models.AuditCheckpoint{}).Where("head_id >= ?", head-1).Where("head_id < ?", head).Count(&n).Error)
			assert.Zero(t, n, "no checkpoint at the lower head")
		})
	}
}

// The same truncation, with the evidence a writer without the key can hide
// hidden: the high-water mark deleted and a later checkpoint row that does not
// authenticate inserted, so the newest row is no proof. The authenticated
// checkpoint behind it still certifies the removed row: the resume refuses.
func TestRestartResume_TruncatedTail_OlderCheckpointStillCounts(t *testing.T) {
	for _, b := range olderReplicaBackends {
		t.Run(b.name, func(t *testing.T) {
			var cp *models.AuditCheckpoint
			f, pre := restartedOn(t, b, 0, purgeRestartNow, true, func(f *restartDiff) {
				f.events(2)
				var err error
				cp, _, err = f.c.WriteAuditCheckpoint(f.ctx)
				require.NoError(t, err)
			})
			require.NotEmpty(t, pre, "precondition: a state row from before the restart")
			f.exec("DELETE FROM audit_events WHERE id = ?", cp.HeadID)
			f.exec("DELETE FROM system_metadata WHERE key = ?", auditHighWaterKey)
			require.NoError(t, f.db.Create(&models.AuditCheckpoint{ChainedEvents: 1, HeadID: cp.HeadID - 1, HeadHash: cp.HeadHash,
				KeyVersion: cp.KeyVersion, Signature: "00"}).Error)
			f.setMeta(auditVerifyStateKey, pre)

			p, err := f.c.AuditSegmentRestartUnfinished(f.ctx)
			require.NoError(t, err)
			require.NotNil(t, p, "precondition: the restart reads unfinished")
			_, err = f.c.ResumeAuditSegmentRestart(f.ctx, p.Digest)
			require.ErrorIs(t, err, ErrAuditRestartRefused)
			assert.Contains(t, err.Error(), "a resume never certifies fewer rows")
			assert.Contains(t, err.Error(), "signed checkpoint #")
		})
	}
}

func (f *restartDiff) lastRestartDigest() string {
	f.t.Helper()
	set, err := f.c.loadAuditSeals(f.ctx)
	require.NoError(f.t, err)
	r := set.restarts()
	require.NotEmpty(f.t, r)
	return r[len(r)-1].digest()
}
