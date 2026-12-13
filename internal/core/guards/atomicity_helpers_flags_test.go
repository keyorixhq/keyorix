package guards

import (
	"path/filepath"
	"testing"
)

// TestAtomicityGuard_HelperOnlyFindingsAreMarked pins which findings are report-only
// during the rollout of the helper widening (guardrules.Rollout in
// TestAtomicityGuard_UnclassifiedMultiWriteFunction and _AuditBeforeWrite): a hit the
// pre-widening scan also made stays blocking (viaHelper false), one that exists only
// because of a helper call is marked.
func TestAtomicityGuard_HelperOnlyFindingsAreMarked(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeTree(t, root, map[string]string{"planted.go": plantedHelperSource + `
func (c *KeyorixCore) plantedTwoDirect(ctx context.Context) error {
	if err := c.storage.CreateOther(ctx); err != nil {
		return err
	}
	return c.storage.CreateThing(ctx, 1)
}

func (c *KeyorixCore) plantedAuditThenDirect(ctx context.Context) error {
	c.writeAuditEvent(ctx, "x.done", nil, nil, "")
	return c.storage.CreateThing(ctx, 1)
}
`})
	files := []string{filepath.Join(root, "planted.go")}

	write := map[string]bool{}
	for _, h := range scanAtomicityHits(t, files) {
		write[h.fn] = h.viaHelper
	}
	if v, ok := write["(*KeyorixCore).plantedTwoDirect"]; !ok || v {
		t.Errorf("plantedTwoDirect: hit=%v viaHelper=%v, want a blocking (not helper-only) hit", ok, v)
	}
	if v, ok := write["(*KeyorixCore).plantedDirectPlusHelper"]; !ok || !v {
		t.Errorf("plantedDirectPlusHelper: hit=%v viaHelper=%v, want a helper-only hit (one direct write, one helper)", ok, v)
	}

	audit := map[string]bool{}
	for _, h := range scanAuditBeforeWriteHits(t, files) {
		audit[h.fn] = h.viaHelper
	}
	if v, ok := audit["(*KeyorixCore).plantedAuditThenDirect"]; !ok || v {
		t.Errorf("plantedAuditThenDirect: hit=%v viaHelper=%v, want a blocking hit", ok, v)
	}
	if v, ok := audit["(*KeyorixCore).plantedAuditThenHelper"]; !ok || !v {
		t.Errorf("plantedAuditThenHelper: hit=%v viaHelper=%v, want a helper-only hit", ok, v)
	}
}
