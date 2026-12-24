package core

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
)

// The store's seed pin (pinAuditGenesisSeed): a walk seeded at a version 4
// row is accepted only when the segment names that row as the genesis of the
// newest restart record; without the name, or naming another record, it reads
// broken.
func TestRestartGenesisSeed_Pinned(t *testing.T) {
	f := modifiedRestart(t)
	seg := corestorage.AuditChainSegment{AfterID: 10, SeedHash: f.entryHash(10)}
	walk := func(g *corestorage.AuditChainGenesis) *corestorage.AuditChainVerification {
		s := seg
		s.Genesis = g
		v, err := f.c.storage.VerifyAuditChainSegment(f.ctx, s)
		require.NoError(t, err)
		return v
	}
	named := &corestorage.AuditChainGenesis{AfterTailID: 9, DeploymentID: restartDiffDep, Segment: 2, RecordDigest: f.digests[0]}
	v := walk(named)
	require.True(t, v.Valid, v.Reason)
	assert.Equal(t, int64(2), v.ChainedEvents)
	restarted := modifiedRestart(t)
	full, err := restarted.c.VerifyAuditChain(restarted.ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, full.SealRestarts)
	assert.Equal(t, AuditVerifyStatusRestarted, fullAuditVerifyReport(full).Status)
	assert.False(t, walk(nil).Valid, "a version 4 seed with no restart named")
	other := *named
	other.RecordDigest = strings.Repeat("3", 64)
	assert.False(t, walk(&other).Valid, "a genesis of another record")
	later := *named
	later.AfterTailID = 5
	assert.False(t, walk(&later).Valid, "not the lowest id after the closed tail")
}

func TestAuditRestartShapeValid(t *testing.T) {
	valid := func() *auditSeal {
		r := &auditSeal{V: 3, Seq: 1, Operator: "ops", Approver: "sec", Kind: auditSealKindRestart}
		r.DeploymentID, r.Plan, r.Segment, r.Canon, r.RollbackCheck = restartDiffDep, restartDiffPlan, 2, 1, "none"
		r.Closed = &auditClosedSeg{From: auditSegRow{ID: 1, Hash: "h"}, Tail: auditSegRow{ID: 9, EntryHash: "e"}, Rows: 9,
			RowsDigest: restartDiffEvid, Breaks: []auditSegBreak{{ID: 5, Kind: "modified"}}, BreakCount: 1}
		return r
	}
	require.True(t, auditSealShapeValid(valid()))
	for name, edit := range map[string]func(r *auditSeal){
		"same person":            func(r *auditSeal) { r.Approver = "OPS" },
		"bad deployment":         func(r *auditSeal) { r.DeploymentID = "" },
		"segment 1":              func(r *auditSeal) { r.Segment = 1 },
		"unknown canon":          func(r *auditSeal) { r.Canon = 2 },
		"no closed":              func(r *auditSeal) { r.Closed = nil },
		"unknown rollback check": func(r *auditSeal) { r.RollbackCheck = "trust-me" },
		"break outside segment":  func(r *auditSeal) { r.Closed.Breaks[0].ID = 10 },
		"unknown break kind":     func(r *auditSeal) { r.Closed.Breaks[0].Kind = "fine" },
		"count below list":       func(r *auditSeal) { r.Closed.BreakCount = 0 },
		"state entry after row": func(r *auditSeal) {
			r.Closed.Breaks = append(r.Closed.Breaks, auditSegBreak{Kind: "state_discontinuity", State: "s"})
		},
		"breaks not ascending": func(r *auditSeal) {
			r.Closed.Breaks = append(r.Closed.Breaks, auditSegBreak{ID: 5, Kind: "linkage"})
			r.Closed.BreakCount = 2
		},
		"missing range past row": func(r *auditSeal) {
			r.Closed.Breaks[0] = auditSegBreak{ID: 5, Kind: "missing", FromID: 3, ThroughID: 5}
		},
		"loss fields": func(r *auditSeal) { r.Gaps = []AuditSealGap{{ResumeID: 3}} },
		"reclose of open segment": func(r *auditSeal) {
			r.Reclosed = []auditReclosed{{Segment: 1, Seq: 1, Rows: 1, RowsDigest: restartDiffEvid}}
		},
		"restart fields on a loss": func(r *auditSeal) { r.V, r.Kind = 1, "" },
	} {
		r := valid()
		edit(r)
		assert.False(t, auditSealShapeValid(r), name)
	}
}
