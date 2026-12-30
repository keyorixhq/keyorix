// audit_retention_publication_test.go — D2 of FABLE-INFOSEC-AUDIT-1
// (INFOSEC-AUDIT-ANCHOR-1): a retention purge that removes the anchor
// publication marker signs its id into the retention anchor (layout v4p,
// stored under the "v4" tag); later purges and key changes carry it. The
// online read and the offline side are in internal/auditverify
// (anchor_publication_fact_test.go, retention_v4p_format_test.go).
package core

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
)

// The v4p forms. internal/auditverify's TestRetentionAnchorV4P_ExactByteFormat
// pins the same strings on the offline side (INV-AUDITVERIFY-03).
func TestAuditRetentionAnchorCanonicalV4P_ExactByteFormat(t *testing.T) {
	t.Parallel()
	b := storage.AuditPurgedBreak{FirstBrokenID: 3, Kind: "row", Purges: 2}
	assert.Equal(t, "retanchor-v4p\x00dep-A\x009\x00prevhash\x00entryhash\x001234\x003\x00row\x002\x007\x00v1",
		auditRetentionAnchorCanonicalV4P("dep-A", 9, "prevhash", "entryhash", 1234, b, 7, "v1"))
	assert.Equal(t, "retanchor-v4p\x00\x009\x00prevhash\x00entryhash\x001234\x000\x00\x000\x007\x00v1",
		auditRetentionAnchorCanonicalV4P("", 9, "prevhash", "entryhash", 1234, storage.AuditPurgedBreak{}, 7, "v1"))
	assert.Equal(t, "v4\x1fdep-A\x1f9\x1fprevhash\x1fentryhash\x1f1234\x1f3\x1frow\x1f2\x1f7\x1fv1\x1fsig",
		auditRetentionAnchorValueV4P("dep-A", 9, "prevhash", "entryhash", 1234, b, 7, "v1", "sig"))
	assert.Equal(t, "v4\x1f\x1f9\x1fprevhash\x1fentryhash\x1f1234\x1f0\x1f\x1f0\x1f7\x1fv1\x1fsig",
		auditRetentionAnchorValueV4P("", 9, "prevhash", "entryhash", 1234, storage.AuditPurgedBreak{}, 7, "v1", "sig"))
}

func TestAuditRetentionAnchorV4P_ParseRoundTripAndMalformed(t *testing.T) {
	t.Parallel()
	b := storage.AuditPurgedBreak{FirstBrokenID: 3, Kind: "link", Purges: 1}
	for _, dep := range []string{"", "dep-A"} {
		a, ok := parseAuditRetentionAnchor(auditRetentionAnchorValueV4P(dep, 9, "p", "e", 4, b, 7, "v1", "sig"))
		require.True(t, ok, dep)
		assert.Equal(t, storedRetentionAnchor{layout: "v4p", deployment: dep, brk: &b, pubSince: 7, rowID: 9, prevHash: "p", entryHash: "e",
			purged: 4, keyVersion: "v1", sig: "sig"}, a)
		a, ok = parseAuditRetentionAnchor(auditRetentionAnchorValueV4P(dep, 9, "p", "e", 4, storage.AuditPurgedBreak{}, 7, "v1", "sig"))
		require.True(t, ok, dep)
		assert.Equal(t, storedRetentionAnchor{layout: "v4p", deployment: dep, pubSince: 7, rowID: 9, prevHash: "p", entryHash: "e",
			purged: 4, keyVersion: "v1", sig: "sig"}, a)
	}
	for _, val := range []string{
		"v4\x1fdep-A\x1f9\x1fp\x1fe\x1f4\x1f0\x1f\x1f0\x1f0\x1fv1\x1fsig",      // publication id 0
		"v4\x1fdep-A\x1f9\x1fp\x1fe\x1f4\x1f0\x1f\x1f0\x1fx\x1fv1\x1fsig",      // publication id not a number
		"v4\x1fdep-A\x1f9\x1fp\x1fe\x1f4\x1f3\x1f\x1f0\x1f7\x1fv1\x1fsig",      // half a break
		"v4\x1fdep-A\x1f9\x1fp\x1fe\x1f4\x1f0\x1flink\x1f0\x1f7\x1fv1\x1fsig",  // half a break
		"v4\x1fdep-A\x1f9\x1fp\x1fe\x1f4\x1f3\x1fgap\x1f1\x1f7\x1fv1\x1fsig",   // kind
		"v4\x1fdep A\x1f9\x1fp\x1fe\x1f4\x1f0\x1f\x1f0\x1f7\x1fv1\x1fsig",      // deployment id
		"v4\x1fdep-A\x1f0\x1fp\x1fe\x1f4\x1f0\x1f\x1f0\x1f7\x1fv1\x1fsig",      // row id
		"v3\x1fdep-A\x1f9\x1fp\x1fe\x1f4\x1f0\x1f\x1f0\x1f7\x1fv1\x1fsig",      // tag
		"v4\x1fdep-A\x1f9\x1fp\x1fe\x1f4\x1f0\x1f\x1f0\x1f7\x1fv1\x1fsig\x1fx", // a field long
	} {
		_, ok := parseAuditRetentionAnchor(val)
		assert.False(t, ok, "%q", val)
	}
}

// The signature covers the publication id, and dropping it (the same fields
// as a v4 or a v2 value) never leaves a valid signature.
func TestAuditRetentionAnchorV4P_SignatureCoversThePublicationFact(t *testing.T) {
	t.Parallel()
	c, _ := newCheckpointCore(t)
	b := storage.AuditPurgedBreak{FirstBrokenID: 3, Kind: "row", Purges: 1}
	a := storedRetentionAnchor{layout: "v4p", brk: &b, pubSince: 7, rowID: 9, prevHash: "p", entryHash: "e", purged: 4, keyVersion: "v1"}
	a.sig = c.expectedRetentionAnchorSig(a)
	e := a
	e.pubSince = 8
	assert.NotEqual(t, a.sig, c.expectedRetentionAnchorSig(e))
	v4 := a
	v4.layout = "v4"
	assert.NotEqual(t, a.sig, c.expectedRetentionAnchorSig(v4))
	v2 := a
	v2.layout, v2.brk = "v2", nil
	nb := a
	nb.brk = nil
	assert.NotEqual(t, c.expectedRetentionAnchorSig(nb), c.expectedRetentionAnchorSig(v2))
}

func TestPublicationFact_SurvivesLaterPurgesAndKeyChange(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		prbProductionTriggers(t, e)
		ctx := context.Background()
		fcCertify(t, e)
		require.True(t, e.c.writeAuditEventFull(ctx, auditAnchorPublicationMarkerEvent, nil, nil, nil, "", "publication on"))
		marker, err := e.c.auditAnchorMarkerID(ctx)
		require.NoError(t, err)
		require.NotZero(t, marker)
		prbPurgeAll(t, e, e.c)

		gone, err := e.c.auditAnchorMarkerID(ctx)
		require.NoError(t, err)
		require.Zero(t, gone, "test premise: the purge removed the marker")
		a, err := e.c.loadAuditRetentionAnchor(ctx)
		require.NoError(t, err)
		require.NotNil(t, a)
		assert.Equal(t, marker, a.PublicationSince)
		assert.Nil(t, a.PurgedBreak, "a healthy purge records no break")
		val := prbAnchorValue(t, e.db)
		assert.Equal(t, "v4\x1f", val[:3], "the stored tag the PostgreSQL layout trigger keys on")
		assert.Len(t, strings.Split(val, auditRetentionAnchorSep), 12)
		got, err := e.c.AuditAnchorPublicationMarkerID(ctx)
		require.NoError(t, err)
		assert.Equal(t, marker, got, "the admin commands see the signed fact")

		prbPurgeAll(t, e, e.c)
		a, err = e.c.loadAuditRetentionAnchor(ctx)
		require.NoError(t, err)
		require.NotNil(t, a)
		assert.Equal(t, marker, a.PublicationSince, "a later purge carries the fact")

		c2 := aktRotate(t, e)
		a, err = c2.loadAuditRetentionAnchor(ctx)
		require.NoError(t, err)
		require.NotNil(t, a, "the key change re-signed the anchor under the new key")
		assert.Equal(t, marker, a.PublicationSince)
		assert.Contains(t, prbAnchorValue(t, e.db), "\x1fv2\x1f")
	})
}

// Without the marker nothing changes: the purge writes the layout it wrote
// before (no publication fact).
func TestPublicationFact_NoMarkerKeepsOldLayout(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		prbProductionTriggers(t, e)
		fcCertify(t, e)
		prbPurgeAll(t, e, e.c)
		a, err := e.c.loadAuditRetentionAnchor(context.Background())
		require.NoError(t, err)
		require.NotNil(t, a)
		assert.Zero(t, a.PublicationSince)
		assert.Less(t, len(strings.Split(prbAnchorValue(t, e.db), auditRetentionAnchorSep)), 12)
	})
}
