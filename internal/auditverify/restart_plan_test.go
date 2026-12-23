package auditverify_test

// The segment restart planner (AUDIT-RESTART-CMD-1). The expected closed
// segment is written from what each test did to the rows (the restartChain
// fixtures), never from the planner's own walk.

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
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
		forged, tail := g+1, c.head()
		require.Equal(t, g+2, tail, "the two events after the genesis row")
		c.exec("UPDATE audit_events SET description = ? WHERE id = ?", "forged", forged)
		p, err := planRestart(c, 0)
		require.NoError(t, err)
		want := c.closed(g, tail, auditverify.GenesisPrevHash(depA, 2, c.digests[0]),
			[]auditverify.SegmentBreak{{ID: forged, Kind: auditverify.BreakModified, EntryHash: c.entryHash(forged)}}, 1)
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
			c, g := modifiedChain(e.other())
			c.exec("UPDATE audit_events SET description = ? WHERE id = ?", "forged", g+1)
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

// writeRestart signs rec and writes it with its genesis row through the
// store's restart transaction, as the command does; it keeps the fixture's
// seal list in step and returns the genesis id.
func writeRestart(c *restartChain, rec *auditverify.Seal) (uint, error) {
	c.t.Helper()
	payload, err := json.Marshal(rec)
	require.NoError(c.t, err)
	line := auditverify.SignSealLine(payload, fixedCheckpointKey, "v1")
	old := strings.Join(c.lines, "\n")
	next := line
	if len(c.lines) > 0 {
		next = old + "\n" + line
	}
	id, err := c.local.AppendAuditSegmentRestart(c.ctx, &store.AuditSegmentRestart{OldSeals: old, OldFound: len(c.lines) > 0, NewSeals: next,
		DeploymentID: c.dep, Segment: rec.Segment, RecordDigest: digestOf(payload), At: time.Date(2026, 12, 20, 10, 15, 3, 0, time.UTC)})
	if err == nil {
		c.lines, c.digests = append(c.lines, line), append(c.digests, digestOf(payload))
	}
	return id, err
}

func countRows(c *restartChain, where string, args ...any) int64 {
	c.t.Helper()
	var n int64
	require.NoError(c.t, c.db.Model(&models.AuditEvent{}).Where(where, args...).Count(&n).Error)
	return n
}

// The planner, the record and the store's restart transaction together: a
// chain broken at row 5, then (after the first restart) at row 11, reads
// RESTARTED after each restart and its certified head.
func TestPlanRestart_StoreWritesRestart_Restarted(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		c := newRestartChain(e, depA, 5)
		c.exec("UPDATE audit_events SET description = ? WHERE id = 5", "forged")
		p, err := planRestart(c, 5)
		require.NoError(t, err)
		p.RollbackCheck = "none"
		g, err := writeRestart(c, p.Record(restartIdentity()))
		require.NoError(t, err)
		assert.Equal(t, uint(10), g)
		c.events(2)
		c.certify(9 + 3)
		requireRestarted(t, c.verify(auditverify.Options{}))

		c.exec("UPDATE audit_events SET description = ? WHERE id = 11", "forged")
		p, err = planRestart(c, 11)
		require.NoError(t, err)
		p.RollbackCheck = "none"
		_, err = writeRestart(c, p.Record(restartIdentity()))
		require.NoError(t, err)
		c.events(1)
		c.certify(9 + 3 + 2)
		r := c.verify(auditverify.Options{})
		requireRestarted(t, r)
		require.Len(t, r.Segments, 3)
	})
}

// The restart transaction writes the record and the genesis row or neither:
// a seal row that moved since the plan, or a genesis insert that fails after
// the seal row was swapped, leaves both as they were.
func TestAppendAuditSegmentRestart_BothOrNeither(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		c := newRestartChain(e, depA, 5)
		c.exec("UPDATE audit_events SET description = ? WHERE id = 5", "forged")
		p, err := planRestart(c, 5)
		require.NoError(t, err)
		p.RollbackCheck = "none"
		rec := p.Record(restartIdentity())

		c.lines = []string{"stale"}
		_, err = writeRestart(c, rec)
		require.ErrorIs(t, err, store.ErrAuditSealsChanged)
		c.lines = nil
		assert.Zero(t, countRows(c, "event_type = ?", genesisEvent))
		assert.Zero(t, countMeta(c, "audit_seals"))

		if c.db.Dialector.Name() == "postgres" {
			c.exec(`CREATE FUNCTION refuse_genesis() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$`)
			c.exec(`CREATE TRIGGER refuse_genesis BEFORE INSERT ON audit_events FOR EACH ROW WHEN (NEW.event_type = 'system.audit_chain_restarted') EXECUTE FUNCTION refuse_genesis()`)
		} else {
			c.exec(`CREATE TRIGGER refuse_genesis BEFORE INSERT ON audit_events WHEN NEW.event_type = 'system.audit_chain_restarted' BEGIN SELECT RAISE(ABORT, 'refused'); END`)
		}
		_, err = writeRestart(c, rec)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "refused")
		assert.Zero(t, countRows(c, "event_type = ?", genesisEvent))
		assert.Zero(t, countMeta(c, "audit_seals"), "the seal row swap is rolled back with the failed genesis insert")
		requireBrokenWith(t, c.verify(auditverify.Options{}), "")
	})
}

// An incomplete restart, a zero event time included, is refused before the
// transaction: nothing is written.
func TestAppendAuditSegmentRestart_IncompleteRefused(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		c := newRestartChain(e, depA, 5)
		ok := func() *store.AuditSegmentRestart {
			return &store.AuditSegmentRestart{NewSeals: "line", DeploymentID: depA, Segment: 2,
				RecordDigest: restartEvidence, At: time.Date(2026, 12, 20, 10, 15, 3, 0, time.UTC)}
		}
		for name, edit := range map[string]func(r *store.AuditSegmentRestart){
			"no seals":      func(r *store.AuditSegmentRestart) { r.NewSeals = "" },
			"segment 1":     func(r *store.AuditSegmentRestart) { r.Segment = 1 },
			"no deployment": func(r *store.AuditSegmentRestart) { r.DeploymentID = "" },
			"short digest":  func(r *store.AuditSegmentRestart) { r.RecordDigest = "abc" },
			"zero time":     func(r *store.AuditSegmentRestart) { r.At = time.Time{} },
		} {
			r := ok()
			edit(r)
			_, err := c.local.AppendAuditSegmentRestart(c.ctx, r)
			require.Error(t, err, name)
			assert.Contains(t, err.Error(), "incomplete restart", name)
		}
		_, err := c.local.AppendAuditSegmentRestart(c.ctx, nil)
		require.Error(t, err)
		assert.Zero(t, countRows(c, "event_type = ?", genesisEvent))
		assert.Zero(t, countMeta(c, "audit_seals"))
	})
}

func countMeta(c *restartChain, key string) int64 {
	c.t.Helper()
	var n int64
	require.NoError(c.t, c.db.Model(&models.SystemMetadata{}).Where("key = ?", key).Count(&n).Error)
	return n
}
