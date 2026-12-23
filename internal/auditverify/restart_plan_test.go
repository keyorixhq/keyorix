package auditverify_test

// The segment restart planner (AUDIT-RESTART-CMD-1). The expected closed
// segment is written from what each test did to the rows (the restartChain
// fixtures), never from the planner's own walk.

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
)

func planRestart(c *restartChain, expect uint64) (*auditverify.RestartPlan, error) {
	return auditverify.PlanRestart(c.ctx, c.open(), auditverify.Options{CheckpointKey: fixedCheckpointKey}, expect)
}

func restartIdentity() auditverify.RestartIdentity {
	return auditverify.RestartIdentity{At: time.Date(2026, 12, 20, 10, 15, 2, 0, time.UTC), Operator: "ops", Approver: "sec",
		OSUser: "root", Host: "host1", Reason: "row 5 changed, no original", Evidence: restartEvidence, RecoveryKeyGeneration: 1}
}

// The plan of a chain whose row 5 was changed commits to segment 1 as it
// stands, and the record built from it, stored with its genesis row as the
// command writes them, makes the chain read RESTARTED.
func TestPlanRestart_ModifiedRow_PlanCommitsAndRestarts(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		c := newRestartChain(e, depA, 5)
		c.exec("UPDATE audit_events SET description = ? WHERE id = 5", "forged")
		p, err := planRestart(c, 5)
		require.NoError(t, err)
		want := c.closed(1, 9, auditverify.GenesisHash, []auditverify.SegmentBreak{{ID: 5, Kind: auditverify.BreakModified, EntryHash: c.entryHash(5)}}, 1)
		assert.Equal(t, *want, p.Closed)
		assert.Equal(t, uint64(5), p.FirstBrokenID)
		assert.Equal(t, 1, p.Seq)
		assert.Empty(t, p.Prev)
		assert.Equal(t, 2, p.Segment)
		assert.Equal(t, depA, p.DeploymentID)

		p.RollbackCheck = "none"
		rec := p.Record(restartIdentity())
		require.NotNil(t, rec)
		assert.Equal(t, p.Digest(), rec.Plan)
		payload, err := json.Marshal(rec)
		require.NoError(t, err)
		d := c.store(rec)
		assert.Equal(t, c.lines[0], auditverify.SignSealLine(payload, fixedCheckpointKey, "v1"), "the line the command signs is the one the verifier reads")
		c.genesis(depA, p.Segment, d, 0)
		c.events(2)
		c.certify(9 + 3)
		requireRestarted(t, c.verify(auditverify.Options{}))
	})
}

// A break in segment 2 is planned from segment 2's genesis row: the record
// is the second, opens segment 3 and links to the first.
func TestPlanRestart_BreakInCurrentSegment_FromGenesis(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		c, g := modifiedChain(e)
		c.exec("UPDATE audit_events SET description = ? WHERE id = 11", "forged")
		p, err := planRestart(c, 0)
		require.NoError(t, err)
		want := c.closed(g, 12, auditverify.GenesisPrevHash(depA, 2, c.digests[0]),
			[]auditverify.SegmentBreak{{ID: 11, Kind: auditverify.BreakModified, EntryHash: c.entryHash(11)}}, 1)
		assert.Equal(t, *want, p.Closed)
		assert.Equal(t, 2, p.Seq)
		assert.Equal(t, c.digests[0], p.Prev)
		assert.Equal(t, 3, p.Segment)
	})
}

// Any change to a row of the segment between the plan run and the confirm
// run changes the plan digest (F6), an unhashed column included.
func TestPlanRestart_DigestCoversEveryRow(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		c := newRestartChain(e, depA, 5)
		c.exec("UPDATE audit_events SET description = ? WHERE id = 5", "forged")
		p1, err := planRestart(c, 5)
		require.NoError(t, err)
		p2, err := planRestart(c, 5)
		require.NoError(t, err)
		assert.Equal(t, p1.Digest(), p2.Digest(), "the same chain plans the same digest")
		c.exec("UPDATE audit_events SET request_id = ? WHERE id = 7", "req-edited")
		p3, err := planRestart(c, 5)
		require.NoError(t, err)
		assert.NotEqual(t, p1.Digest(), p3.Digest())
	})
}

func requireRestartRefused(t *testing.T, err error, want string) {
	t.Helper()
	require.ErrorIs(t, err, auditverify.ErrRestartRefused)
	assert.Contains(t, err.Error(), want)
}

func TestPlanRestart_Refusals(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		t.Run("valid", func(t *testing.T) {
			c := newRestartChain(e.other(), depA, 3)
			c.certify(7)
			_, err := planRestart(c, 0)
			requireRestartRefused(t, err, "nothing to restart: the chain reads VALID")
		})
		t.Run("restarted", func(t *testing.T) {
			c, _ := modifiedChain(e.other())
			_, err := planRestart(c, 0)
			requireRestartRefused(t, err, "nothing to restart: the chain reads RESTARTED")
		})
		t.Run("no key", func(t *testing.T) {
			c := newRestartChain(e.other(), depA, 3)
			_, err := auditverify.PlanRestart(c.ctx, c.open(), auditverify.Options{}, 0)
			requireRestartRefused(t, err, "the checkpoint key is required")
		})
		t.Run("expected first broken id", func(t *testing.T) {
			c := newRestartChain(e.other(), depA, 5)
			c.exec("UPDATE audit_events SET description = ? WHERE id = 5", "forged")
			_, err := planRestart(c, 6)
			requireRestartRefused(t, err, "the chain breaks at #5, not #6")
		})
		t.Run("only lost rows", func(t *testing.T) {
			c := newRestartChain(e.other(), depA, 5)
			c.exec("DELETE FROM audit_events WHERE id = 5")
			_, err := planRestart(c, 0)
			requireRestartRefused(t, err, "accept-loss")
		})
		t.Run("altered seal record", func(t *testing.T) {
			c, _ := modifiedChain(e.other())
			c.exec("UPDATE audit_events SET description = ? WHERE id = 11", "forged")
			c.setMeta("audit_seals", c.lines[0]+"x")
			_, err := planRestart(c, 0)
			requireRestartRefused(t, err, "restore a backup")
		})
		t.Run("newer row version", func(t *testing.T) {
			c := newRestartChain(e.other(), depA, 5)
			c.exec("UPDATE audit_events SET hash_version = 9 WHERE id = 6")
			_, err := planRestart(c, 0)
			requireRestartRefused(t, err, "upgrade first")
		})
	})
}
