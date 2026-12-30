package auditverify

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRetentionAnchorV4P_ExactByteFormat pins the v4p retention anchor (D2 of
// FABLE-INFOSEC-AUDIT-1); the same strings are pinned in internal/core's
// audit_retention_publication_test.go (INV-AUDITVERIFY-03).
func TestRetentionAnchorV4P_ExactByteFormat(t *testing.T) {
	b := PurgedBreak{FirstBrokenID: 3, Kind: "row", Purges: 2}
	assert.Equal(t, "retanchor-v4p\x00dep-A\x009\x00prevhash\x00entryhash\x001234\x003\x00row\x002\x007\x00v1",
		retentionAnchorCanonicalV4P("dep-A", 9, "prevhash", "entryhash", 1234, b, 7, "v1"))
	assert.Equal(t, "retanchor-v4p\x00\x009\x00prevhash\x00entryhash\x001234\x000\x00\x000\x007\x00v1",
		retentionAnchorCanonicalV4P("", 9, "prevhash", "entryhash", 1234, PurgedBreak{}, 7, "v1"))
	assert.Equal(t, "v4\x1fdep-A\x1f9\x1fprevhash\x1fentryhash\x1f1234\x1f3\x1frow\x1f2\x1f7\x1fv1\x1fsig",
		EncodeRetentionAnchorV4P("dep-A", 9, "prevhash", "entryhash", 1234, b, 7, "v1", "sig"))
	assert.Equal(t, "v4\x1f\x1f9\x1fprevhash\x1fentryhash\x1f1234\x1f0\x1f\x1f0\x1f7\x1fv1\x1fsig",
		EncodeRetentionAnchorV4P("", 9, "prevhash", "entryhash", 1234, PurgedBreak{}, 7, "v1", "sig"))
}

func TestRetentionAnchorV4P_RoundTripAndMalformed(t *testing.T) {
	key := []byte("test-key-0123456789012345678901")
	for _, b := range []*PurgedBreak{nil, {FirstBrokenID: 3, Kind: "link", Purges: 1}} {
		var bb PurgedBreak
		if b != nil {
			bb = *b
		}
		for _, dep := range []string{"", "dep-A"} {
			val := EncodeRetentionAnchorV4P(dep, 9, "p", "e", 4, bb, 7, "v1", SignRetentionAnchorV4P(dep, 9, "p", "e", 4, bb, 7, "v1", key))
			a, ok := ParseRetentionAnchorValue(val)
			require.True(t, ok, dep)
			assert.Equal(t, "v4p", a.Layout)
			assert.Equal(t, dep, a.DeploymentID)
			assert.Equal(t, b, a.PurgedBreak)
			assert.Equal(t, uint64(7), a.PublicationSince)
			assert.Equal(t, uint64(9), a.RowID)
			assert.True(t, a.SigMatches(key))
			e := a
			e.PublicationSince = 8
			assert.False(t, e.SigMatches(key), "the signature covers the publication id")
			e = a
			e.Layout = "v4"
			if b != nil {
				assert.False(t, e.SigMatches(key), "a v4p signature does not verify as v4")
			}
		}
	}
	for _, val := range []string{
		"v4\x1fdep-A\x1f9\x1fp\x1fe\x1f4\x1f0\x1f\x1f0\x1f0\x1fv1\x1fsig",
		"v4\x1fdep-A\x1f9\x1fp\x1fe\x1f4\x1f0\x1f\x1f0\x1fx\x1fv1\x1fsig",
		"v4\x1fdep-A\x1f9\x1fp\x1fe\x1f4\x1f3\x1f\x1f0\x1f7\x1fv1\x1fsig",
		"v4\x1fdep-A\x1f9\x1fp\x1fe\x1f4\x1f0\x1flink\x1f0\x1f7\x1fv1\x1fsig",
		"v4\x1fdep-A\x1f9\x1fp\x1fe\x1f4\x1f3\x1fgap\x1f1\x1f7\x1fv1\x1fsig",
		"v4\x1fdep A\x1f9\x1fp\x1fe\x1f4\x1f0\x1f\x1f0\x1f7\x1fv1\x1fsig",
		"v4\x1fdep-A\x1f0\x1fp\x1fe\x1f4\x1f0\x1f\x1f0\x1f7\x1fv1\x1fsig",
		"v3\x1fdep-A\x1f9\x1fp\x1fe\x1f4\x1f0\x1f\x1f0\x1f7\x1fv1\x1fsig",
	} {
		_, ok := ParseRetentionAnchorValue(val)
		assert.False(t, ok, "%q", val)
	}
}
