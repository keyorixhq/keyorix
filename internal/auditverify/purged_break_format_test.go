package auditverify

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPurgedBreakV4_ExactByteFormat pins the v4 retention anchor (#5926); the
// same strings are pinned in internal/core's audit_retention_break_test.go
// (INV-AUDITVERIFY-03), the reason text included.
func TestPurgedBreakV4_ExactByteFormat(t *testing.T) {
	b := PurgedBreak{FirstBrokenID: 3, Kind: "row", Purges: 2}
	assert.Equal(t, "retanchor-v4\x00dep-A\x009\x00prevhash\x00entryhash\x001234\x003\x00row\x002\x00v1",
		retentionAnchorCanonicalV4("dep-A", 9, "prevhash", "entryhash", 1234, b, "v1"))
	assert.Equal(t, "retanchor-v4\x00\x009\x00prevhash\x00entryhash\x001234\x003\x00row\x002\x00v1",
		retentionAnchorCanonicalV4("", 9, "prevhash", "entryhash", 1234, b, "v1"))
	assert.Equal(t, "v4\x1fdep-A\x1f9\x1fprevhash\x1fentryhash\x1f1234\x1f3\x1frow\x1f2\x1fv1\x1fsig",
		EncodeRetentionAnchorV4("dep-A", 9, "prevhash", "entryhash", 1234, b, "v1", "sig"))
	assert.Equal(t, "a retention purge removed rows of a broken audit chain (first broken #3, row break; 2 purge(s)); "+
		"the signed retention anchor at #9 keeps the break, and the removed rows can no longer be re-verified (ADR-134 segment restart)",
		PurgedBreakReason(9, b))
}

func TestPurgedBreakV4_RoundTripAndMalformed(t *testing.T) {
	key := []byte("test-key-0123456789012345678901")
	b := PurgedBreak{FirstBrokenID: 3, Kind: "link", Purges: 1}
	for _, dep := range []string{"", "dep-A"} {
		val := EncodeRetentionAnchorV4(dep, 9, "p", "e", 4, b, "v1", SignRetentionAnchorV4(dep, 9, "p", "e", 4, b, "v1", key))
		a, ok := ParseRetentionAnchorValue(val)
		require.True(t, ok, dep)
		assert.Equal(t, "v4", a.Layout)
		assert.Equal(t, dep, a.DeploymentID)
		assert.Equal(t, &b, a.PurgedBreak)
		assert.Equal(t, uint64(9), a.RowID)
		assert.Equal(t, int64(4), a.PurgedEvents)
		assert.True(t, a.SigMatches(key))
		// The signature covers the break.
		for _, edit := range []PurgedBreak{{4, "link", 1}, {3, "row", 1}, {3, "link", 2}} {
			e := a
			e.PurgedBreak = &edit
			assert.False(t, e.SigMatches(key), "%+v", edit)
		}
	}
	for _, val := range []string{
		"v4\x1fdep A\x1f9\x1fp\x1fe\x1f4\x1f3\x1frow\x1f1\x1fv1\x1fsig",
		"v4\x1fdep-A\x1f9\x1fp\x1fe\x1f4\x1f0\x1frow\x1f1\x1fv1\x1fsig",
		"v4\x1fdep-A\x1f9\x1fp\x1fe\x1f4\x1fx\x1frow\x1f1\x1fv1\x1fsig",
		"v4\x1fdep-A\x1f9\x1fp\x1fe\x1f4\x1f3\x1fgap\x1f1\x1fv1\x1fsig",
		"v4\x1fdep-A\x1f9\x1fp\x1fe\x1f4\x1f3\x1frow\x1f0\x1fv1\x1fsig",
		"v4\x1fdep-A\x1f9\x1fp\x1fe\x1f-1\x1f3\x1frow\x1f1\x1fv1\x1fsig",
		"v4\x1fdep-A\x1f0\x1fp\x1fe\x1f4\x1f3\x1frow\x1f1\x1fv1\x1fsig",
		"v4\x1fdep-A\x1f9\x1fp\x1fe\x1f4\x1f3\x1frow\x1fv1\x1fsig",
	} {
		_, ok := ParseRetentionAnchorValue(val)
		assert.False(t, ok, "%q", val)
	}
}
