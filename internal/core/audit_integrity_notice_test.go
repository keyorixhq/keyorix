package core

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// seedRestartRecords writes version-3 restart records into the seal row by hand
// (this release cannot write them: the restart command only plans). Each rec is
// signed under the core's current checkpoint key, except where badMAC is set.
func seedRestartRecords(t *testing.T, c *KeyorixCore, badMAC bool, recs ...map[string]any) {
	t.Helper()
	lines := make([]string, len(recs))
	for i, r := range recs {
		payload, err := json.Marshal(r)
		require.NoError(t, err)
		mac := auditSealMAC(c.auditCkptKey, c.auditCkptKeyVersion, payload)
		if badMAC {
			mac = strings.Repeat("0", len(mac))
		}
		lines[i] = strings.Join([]string{"aseal-v1", base64.RawURLEncoding.EncodeToString(payload), c.auditCkptKeyVersion, mac}, auditVerifyStateSep)
	}
	require.NoError(t, c.storage.SetSystemMetadata(context.Background(), auditSealsKey, strings.Join(lines, "\n")))
}

// restartRec is a restart record closing segment seg-1 over events from..tail,
// with breakIDs listed as broken rows.
func restartRec(seq, seg int, from, tail uint64, breakIDs ...uint64) map[string]any {
	breaks := make([]map[string]any, len(breakIDs))
	for i, id := range breakIDs {
		breaks[i] = map[string]any{"id": id, "kind": "hash_mismatch"}
	}
	return map[string]any{
		"v": 3, "seq": seq, "kind": "restart", "segment": seg, "at": "2026-12-20T10:00:00Z",
		"closed": map[string]any{
			"from": map[string]any{"id": from}, "tail": map[string]any{"id": tail},
			"breaks": breaks, "break_count": len(breakIDs),
		},
	}
}

func TestAuditIntegrityNotice_NamesClosedSegments(t *testing.T) {
	t.Parallel()
	c, _ := newCheckpointCore(t)
	seedRestartRecords(t, c, false, restartRec(1, 2, 1, 1041, 18, 30))

	n, err := c.AuditIntegrityNotice(context.Background())
	require.NoError(t, err)
	require.NotNil(t, n)
	assert.False(t, n.Unauthenticated)
	require.Len(t, n.Segments, 1)
	assert.Equal(t, AuditClosedSegment{Segment: 1, RestartSeq: 1, RestartAt: n.Segments[0].RestartAt, FromID: 1, ThroughID: 1041, FirstBrokenID: 18, BreakCount: 2}, n.Segments[0])
	assert.Contains(t, n.Message, "Events #1–#1041 belong to closed segment 1, BROKEN at #18 (segment restart #1, 2026-12-20).")
	assert.Contains(t, n.Message, "Do not treat the events of a closed segment as verified.")
}

func TestAuditIntegrityNotice_NilWhenNeverRestarted(t *testing.T) {
	t.Parallel()
	c, _ := newCheckpointCore(t)
	n, err := c.AuditIntegrityNotice(context.Background())
	require.NoError(t, err)
	assert.Nil(t, n, "no seal row")

	require.NoError(t, c.storage.SetSystemMetadata(context.Background(), auditSealsKey, ""))
	n, err = c.AuditIntegrityNotice(context.Background())
	require.NoError(t, err)
	assert.Nil(t, n, "a seal row without restart records")
}

func TestAuditIntegrityNotice_ForgedRecordNamesNothingButSaysSo(t *testing.T) {
	t.Parallel()
	c, _ := newCheckpointCore(t)
	seedRestartRecords(t, c, true, restartRec(1, 2, 1, 1041, 18))

	n, err := c.AuditIntegrityNotice(context.Background())
	require.NoError(t, err)
	require.NotNil(t, n, "a record that does not authenticate must still produce a notice")
	assert.True(t, n.Unauthenticated)
	assert.Empty(t, n.Segments, "no range is named from an unauthenticated record")
	assert.NotContains(t, n.Message, "#1041")
}

func TestAuditIntegrityNotice_NoCheckpointKeySaysSo(t *testing.T) {
	t.Parallel()
	c, _ := newCheckpointCore(t)
	seedRestartRecords(t, c, false, restartRec(1, 2, 1, 1041, 18))
	c.SetAuditCheckpointKey(nil, "")

	n, err := c.AuditIntegrityNotice(context.Background())
	require.NoError(t, err)
	require.NotNil(t, n)
	assert.True(t, n.Unauthenticated)
	assert.Empty(t, n.Segments)
}

func TestAuditIntegrityNotice_RecloseOverridesAndCleanSegmentIsOmitted(t *testing.T) {
	t.Parallel()
	c, _ := newCheckpointCore(t)
	second := restartRec(2, 3, 1042, 2000, 1500)
	// The second restart re-closes segment 1 and finds it clean (F9).
	second["reclosed"] = []map[string]any{{"segment": 1, "breaks": []any{}, "break_count": 0}}
	seedRestartRecords(t, c, false, restartRec(1, 2, 1, 1041, 18), second)

	n, err := c.AuditIntegrityNotice(context.Background())
	require.NoError(t, err)
	require.NotNil(t, n)
	require.Len(t, n.Segments, 1, "segment 1 is clean after the reclose and is not named")
	assert.Equal(t, 2, n.Segments[0].Segment)
	assert.Equal(t, uint64(1500), n.Segments[0].FirstBrokenID)
}

// ADR-134 §7 (retention of restarted deployments): a closed segment is purged
// whole or not at all, and "the segment goes once its tail row falls under the
// cutoff". The retention anchor's RowID is the first id no purge removed, so the
// tail row (ThroughID) is gone exactly when RowID > ThroughID. At RowID ==
// ThroughID the tail row is the first survivor: the segment is still there and is
// named; the notice drops it only from the next id on.
func TestAuditIntegrityNotice_PurgedWholeSegmentIsNotNamed(t *testing.T) {
	t.Parallel()
	const through = 1041
	cases := []struct {
		name      string
		anchorRow uint
		named     bool
	}{
		{"no anchor", 0, true},
		{"anchor past the tail: purged whole", through + 1, false},
		{"anchor far past the tail", through + 500, false},
		{"anchor at the tail: the tail row survives", through, true},
		{"anchor just before the tail: two rows survive", through - 1, true},
		{"anchor at the segment start", 1, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			c, _ := newCheckpointCore(t)
			seedRestartRecords(t, c, false, restartRec(1, 2, 1, through, 18))
			if tc.anchorRow != 0 {
				require.NoError(t, c.persistAuditRetentionAnchor(ctx, c.storage, tc.anchorRow, "prev", "entry", int64(tc.anchorRow-1), nil, 0))
				a, err := c.loadAuditRetentionAnchor(ctx)
				require.NoError(t, err)
				require.NotNil(t, a, "the seeded anchor must authenticate, or the test would not exercise the skip")
				require.Equal(t, tc.anchorRow, a.RowID)
			}

			n, err := c.AuditIntegrityNotice(ctx)
			require.NoError(t, err)
			if !tc.named {
				assert.Nil(t, n, "a segment retention purged whole is not named, and with no other segment there is no notice")
				return
			}
			require.NotNil(t, n)
			assert.False(t, n.Unauthenticated)
			require.Len(t, n.Segments, 1)
			assert.Equal(t, uint64(through), n.Segments[0].ThroughID)
			assert.Contains(t, n.Message, "Events #1–#1041 belong to closed segment 1")
		})
	}
}

// With two closed segments, an anchor past the first one's tail drops only that
// segment: the later one is still named.
func TestAuditIntegrityNotice_PurgedWholeSegmentLeavesTheLaterOneNamed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, _ := newCheckpointCore(t)
	seedRestartRecords(t, c, false, restartRec(1, 2, 1, 1041, 18), restartRec(2, 3, 1042, 2000, 1500))
	require.NoError(t, c.persistAuditRetentionAnchor(ctx, c.storage, 1042, "prev", "entry", 1041, nil, 0))

	n, err := c.AuditIntegrityNotice(ctx)
	require.NoError(t, err)
	require.NotNil(t, n)
	require.Len(t, n.Segments, 1)
	assert.Equal(t, 2, n.Segments[0].Segment)
	assert.NotContains(t, n.Message, "#1041")
	assert.Contains(t, n.Message, "Events #1042–#2000 belong to closed segment 2, BROKEN at #1500")
}

// evidenceNoticeCore is an evidence-pack core (projects migrated, the rest degrades
// as in the other evidence tests) that also holds a checkpoint key and the seal row.
func evidenceNoticeCore(t *testing.T) *KeyorixCore {
	t.Helper()
	c, db := compliancePostureCoreDB(t)
	require.NoError(t, db.AutoMigrate(&models.SystemMetadata{}, &models.AuditEvent{}, &models.AuditCheckpoint{}))
	c.SetAuditCheckpointKey(bytes.Repeat([]byte{0x7}, 32), "v1")
	return c
}

func TestEvidencePack_CarriesSegments(t *testing.T) {
	t.Parallel()
	c := evidenceNoticeCore(t)
	seedRestartRecords(t, c, false, restartRec(1, 2, 1, 1041, 18))

	ev, err := c.GenerateComplianceEvidence(context.Background())
	require.NoError(t, err)
	require.Len(t, ev.Segments, 1)
	assert.Equal(t, uint64(1041), ev.Segments[0].ThroughID)
	assert.Contains(t, ev.IntegrityNotice, "closed segment 1")

	raw, err := json.Marshal(ev)
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"segments":[{`)
	assert.Contains(t, string(raw), `"integrity_notice"`)
}

func TestEvidencePack_SegmentsEmptyWhenNeverRestarted(t *testing.T) {
	t.Parallel()
	c := evidenceNoticeCore(t)
	ev, err := c.GenerateComplianceEvidence(context.Background())
	require.NoError(t, err)
	assert.NotNil(t, ev.Segments)
	assert.Empty(t, ev.Segments)
	assert.Empty(t, ev.IntegrityNotice)
}
