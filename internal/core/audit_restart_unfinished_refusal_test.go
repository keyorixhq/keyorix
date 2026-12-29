package core

// ADR-134 §10.1 rule 6 and §10.2 row 19: while a segment restart is
// unfinished (S2: the record written, the verification state without its
// accepted entry), the retention purge refuses, naming the --resume-seal
// digest, and deletes nothing. After --resume-seal it runs again.

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
)

// unfinishedRestart is brokenAtFive restarted, the run crashing before step 4
// saves the verification state (no completion event is written); it returns
// the record digest. Removing the state row after a completed restart is not
// this: that reads "completed, then put back", never "is unfinished".
func unfinishedRestart(t *testing.T) (*restartDiff, string) {
	t.Helper()
	return unfinishedRestartOn(t, olderReplicaBackends[0])
}

// unfinishedRestartOn is unfinishedRestart on backend b.
func unfinishedRestartOn(t *testing.T, b olderReplicaBackend) (*restartDiff, string) {
	t.Helper()
	f := brokenAtFiveOn(t, b)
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

func (f *restartDiff) auditRows() int64 {
	f.t.Helper()
	var n int64
	require.NoError(f.t, f.db.Table("audit_events").Count(&n).Error)
	return n
}

func TestRestart_PurgeWhileUnfinished_Refused(t *testing.T) {
	f, digest := unfinishedRestart(t)
	// Every row is older than the cutoff: an unguarded purge removes them.
	f.c.SetClockForTesting(func() time.Time { return time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC) })
	before := f.auditRows()

	_, err := f.c.PurgeAuditLogs(f.ctx, AuditLogRetentionConfig{RetentionDays: 30})
	require.Error(t, err, "a purge while the restart is unfinished must be refused")
	assert.Contains(t, err.Error(), "segment restart #1 is unfinished")
	assert.Contains(t, err.Error(), "--resume-seal "+digest)
	assert.Equal(t, before, f.auditRows(), "the refused purge deleted nothing")
	f.requireUnfinished(digest)

	_, err = f.c.ResumeAuditSegmentRestart(f.ctx, digest)
	require.NoError(t, err)
	res, err := f.c.PurgeAuditLogs(f.ctx, AuditLogRetentionConfig{RetentionDays: 30})
	require.NoError(t, err, "after --resume-seal the purge runs")
	assert.Positive(t, res.DeletedCount)
}

// TestRestart_ChainReencodeWhileUnfinished_RefusedByPreflight is the evidence
// for the MigrateAuditChainEncoding row of restartUnfinishedExempt
// (internal/core/guards): the re-encoding's own pre-flight refuses a chain that
// holds a break, and a restarted chain always holds the break it closed, so
// the migration rewrites nothing while the restart is unfinished.
func TestRestart_ChainReencodeWhileUnfinished_RefusedByPreflight(t *testing.T) {
	f, digest := unfinishedRestart(t)
	before := f.auditRows()
	_, err := f.c.MigrateAuditChainEncoding(f.ctx, 0, false)
	require.ErrorIs(t, err, storage.ErrAuditChainReencodeRefused)
	assert.Equal(t, before, f.auditRows(), "no audit.chain_migrated row")
	f.requireUnfinished(digest)
}
