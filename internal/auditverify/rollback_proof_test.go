package auditverify_test

// PG-AUDIT-WITNESS-DESIGN-1 (ADR-127, #5016): a whole-trail rollback, the
// restore of an older but consistent copy of every table the audit chain
// lives in (audit rows, checkpoints, high-water mark, verification state,
// seals). Unlike the truncation cases, nothing signed is erased: every trace
// is put back as it was at the earlier point, so everything inside the
// database agrees with itself.
//
// These are characterisation tests of a documented limit (ADR-127, "What
// audit verify proves on PostgreSQL"; docs/security/threat-models/audit-chain.md
// AUDIT-11). They pin that nothing on the box sees the rollback once no server
// that lived through it is running, and that an anchor exported after the
// rollback point, held off the host, does. The ADR-127 implementation flips
// the "restarted server" assertions to BROKEN.

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core"
)

// rollbackTables are the tables the fixture's audit state lives in.
var rollbackTables = []string{"audit_events", "audit_checkpoints", "system_metadata", "legal_holds"}

// snapshot copies every audit-bearing table (and the id sequences) aside, as a
// database snapshot, pg_dump or file copy taken at this point would.
func (e *truncEnv) snapshot(tag string) {
	e.t.Helper()
	for _, tb := range rollbackTables {
		e.exec(fmt.Sprintf("DROP TABLE IF EXISTS snap_%s_%s", tag, tb))
		e.exec(fmt.Sprintf("CREATE TABLE snap_%s_%s AS SELECT * FROM %s", tag, tb, tb))
	}
	if e.backend == "sqlite" {
		e.exec(fmt.Sprintf("DROP TABLE IF EXISTS snap_%s_seq", tag))
		e.exec(fmt.Sprintf("CREATE TABLE snap_%s_seq AS SELECT * FROM sqlite_sequence", tag))
	}
}

// restoreSnapshot puts every table and id sequence back as snapshot(tag) found them.
func (e *truncEnv) restoreSnapshot(tag string) {
	e.t.Helper()
	for _, tb := range rollbackTables {
		e.exec("DELETE FROM " + tb)
		e.exec(fmt.Sprintf("INSERT INTO %s SELECT * FROM snap_%s_%s", tb, tag, tb))
	}
	if e.backend == "sqlite" {
		e.exec("DELETE FROM sqlite_sequence")
		e.exec(fmt.Sprintf("INSERT INTO sqlite_sequence SELECT * FROM snap_%s_seq", tag))
		return
	}
	for _, tb := range []string{"audit_events", "audit_checkpoints"} {
		e.exec(fmt.Sprintf("SELECT setval(pg_get_serial_sequence('%s','id'), (SELECT MAX(id) FROM %s))", tb, tb))
	}
}

// restartedCore is a server process started after the rollback: no in-memory
// state from before it, the watermark seeded from the database.
func (e *truncEnv) restartedCore() *core.KeyorixCore {
	e.t.Helper()
	c := core.NewKeyorixCore(e.local)
	c.SetAuditCheckpointKey(fixedCheckpointKey, "v1")
	c.SetAuditIncrementalVerification(time.Minute, 4)
	c.SeedAuditWatermark(e.ctx)
	return c
}

// fullVerification runs what `keyorix audit verify --full` runs on c (the
// background full-verification job) and returns its report.
func (e *truncEnv) fullVerification(c *core.KeyorixCore) *core.AuditVerifyReport {
	e.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	// A job that has saved its result releases its process lock a moment later
	// (runAuditFullVerification's defers). A start in that window answers with
	// the finished job's id and started=false: its report is the previous run's,
	// and this run reads nothing (the large-directory test saw 0s of fake time,
	// Postgres only). Start again until the job is this call's own.
	var id string
	for {
		var started bool
		var err error
		id, started, err = c.StartAuditFullVerification(e.ctx)
		require.NoError(e.t, err)
		if started {
			break
		}
		require.True(e.t, time.Now().Before(deadline), "full verification did not start: job %s is still holding the lock", id)
		time.Sleep(10 * time.Millisecond)
	}
	for {
		job, err := c.AuditFullVerificationJob(e.ctx, id)
		require.NoError(e.t, err)
		if job.State != core.AuditVerifyJobRunning {
			require.NotNil(e.t, job.Result, "full verification ended without a report: %s %s", job.State, job.Error)
			return job.Result
		}
		require.True(e.t, time.Now().Before(deadline), "full verification did not finish")
		time.Sleep(10 * time.Millisecond)
	}
}

// rollbackChain writes the server's shape (incremental verification) to a
// first checkpoint, snapshots it, then writes 10 more events and a second
// checkpoint. before and after are export-checkpoint anchors taken at each.
func (e *truncEnv) rollbackChain() (before, after *auditverify.ExternalAnchorBundle) {
	e.t.Helper()
	e.core.SetAuditIncrementalVerification(time.Minute, 4)
	e.log(10, time.Hour)
	_, _, err := e.core.WriteAuditCheckpointIncremental(e.ctx)
	require.NoError(e.t, err)
	e.snapshot("s")
	before = e.anchorBundle()
	e.log(10, time.Hour)
	_, _, err = e.core.WriteAuditCheckpointIncremental(e.ctx)
	require.NoError(e.t, err)
	after = e.anchorBundle()
	require.Greater(e.t, after.ChainedEvents, before.ChainedEvents, "test bug: the second checkpoint must certify more")
	return before, after
}

// The rollback happens while no server runs (the usual shape: stop, restore,
// start). Offline with the key, and the restarted server, read VALID and the
// restarted server checkpoints over it. Only the anchor exported after the
// rollback point catches it; one exported before it cannot.
func TestRollbackProof_WholeSnapshotRestored_UndetectedOnBox_AnchorCatches(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		before, after := e.rollbackChain()
		e.restoreSnapshot("s")

		r := e.verify(fixedCheckpointKey, nil)
		require.Equal(t, auditverify.VerdictValid, r.Verdict, "characterisation of a documented limit changed; reason: %s", r.Reason)
		require.Equal(t, e.count("SELECT COUNT(*) FROM snap_s_audit_events"), r.ChainedEvents, "the chain is back at the snapshot")
		restarted := e.restartedCore()
		inc, err := restarted.VerifyAuditChainIncremental(e.ctx)
		require.NoError(t, err)
		require.Equal(t, core.AuditVerifyStatusValid, inc.Status, "`audit verify` on a restarted server cannot see this rollback; if it can now, tighten this test and ADR-127: %s", inc.Reason)
		full := e.fullVerification(restarted)
		require.Equal(t, core.AuditVerifyStatusValid, full.Status, "`audit verify --full` on a restarted server cannot see this rollback; if it can now, tighten this test and ADR-127: %s", full.Reason)

		require.Equal(t, auditverify.VerdictValid, e.verify(fixedCheckpointKey, before).Verdict, "an anchor from before the rollback point cannot see it")
		requireBroken(t, e.verify(fixedCheckpointKey, after), classExternalAnchor)

		_, wrote, err := restarted.WriteAuditCheckpointIncremental(e.ctx)
		require.NoError(t, err)
		require.True(t, wrote, "a restarted server certifies the rolled-back chain")
		requireBroken(t, e.verify(fixedCheckpointKey, after), classExternalAnchor)
	})
}

// A server that lived through the rollback still holds the newer mark in
// memory: it reads the chain as truncated, refuses to checkpoint, and the
// refusal is recorded in the database, so a restarted server reads BROKEN too.
func TestRollbackProof_WholeSnapshotRestored_UnderRunningServer_Detected(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.rollbackChain()
		e.restoreSnapshot("s")

		v, err := e.core.VerifyAuditChain(e.ctx)
		require.NoError(t, err)
		require.False(t, v.Valid)
		require.Contains(t, v.Reason, classHighWaterTruncation)
		_, wrote, err := e.core.WriteAuditCheckpointIncremental(e.ctx)
		require.Error(t, err)
		require.False(t, wrote)

		st := e.serverStatus()
		require.Equal(t, core.AuditVerifyStatusBroken, st.Status, "server status: %s", st.Reason)
	})
}

// After the rollback the server keeps writing, more events than were lost, and
// checkpoints them: the ids are reused, so the count check alone would pass.
// The after-anchor still catches it, by the rewritten head.
func TestRollbackProof_WholeSnapshotRestoredThenReplayed_AnchorCatchesRewrittenHead(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		_, after := e.rollbackChain()
		e.restoreSnapshot("s")
		c := e.restartedCore()
		e.log(15, 0)
		_, wrote, err := c.WriteAuditCheckpointIncremental(e.ctx)
		require.NoError(t, err)
		require.True(t, wrote)
		require.Greater(t, e.count("SELECT COUNT(*) FROM audit_events"), after.ChainedEvents, "test bug: the count must be back above the after-anchor's")

		r := e.verify(fixedCheckpointKey, nil)
		require.Equal(t, auditverify.VerdictValid, r.Verdict, "characterisation of a documented limit changed; reason: %s", r.Reason)
		requireBroken(t, e.verify(fixedCheckpointKey, after), "certified head was rewritten")
	})
}

// Putting the newer checkpoint rows and system_metadata back over the older
// audit rows is not a consistent rollback: the newer signed state is caught.
func TestRollbackProof_OlderRowsUnderNewerSignedState_Detected(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.rollbackChain()
		e.snapshot("n")
		e.restoreSnapshot("s")
		e.exec("DELETE FROM audit_checkpoints")
		e.exec("INSERT INTO audit_checkpoints SELECT * FROM snap_n_audit_checkpoints")
		e.exec("DELETE FROM system_metadata")
		e.exec("INSERT INTO system_metadata SELECT * FROM snap_n_system_metadata")

		requireBroken(t, e.verify(fixedCheckpointKey, nil), classHighWaterTruncation)
		st := e.serverStatus()
		require.Equal(t, core.AuditVerifyStatusBroken, st.Status, "server status: %s", st.Reason)
	})
}
