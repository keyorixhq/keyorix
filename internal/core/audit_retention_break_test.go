// audit_retention_break_test.go — #5926: a retention purge keeps a chain
// break in the signed v4 retention anchor; later purges and key changes carry
// it, and no verifier reads the chain valid while it is there. The offline
// side and the issue's case matrix are in internal/auditverify
// (purge_after_break_test.go).
package core

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// The v4 forms. internal/auditverify's TestPurgedBreakV4_ExactByteFormat pins
// the same strings on the offline side (INV-AUDITVERIFY-03).
func TestAuditRetentionAnchorCanonicalV4_ExactByteFormat(t *testing.T) {
	t.Parallel()
	b := storage.AuditPurgedBreak{FirstBrokenID: 3, Kind: "row", Purges: 2}
	assert.Equal(t, "retanchor-v4\x00dep-A\x009\x00prevhash\x00entryhash\x001234\x003\x00row\x002\x00v1",
		auditRetentionAnchorCanonicalV4("dep-A", 9, "prevhash", "entryhash", 1234, b, "v1"))
	assert.Equal(t, "retanchor-v4\x00\x009\x00prevhash\x00entryhash\x001234\x003\x00row\x002\x00v1",
		auditRetentionAnchorCanonicalV4("", 9, "prevhash", "entryhash", 1234, b, "v1"))
	assert.Equal(t, "v4\x1fdep-A\x1f9\x1fprevhash\x1fentryhash\x1f1234\x1f3\x1frow\x1f2\x1fv1\x1fsig",
		auditRetentionAnchorValueV4("dep-A", 9, "prevhash", "entryhash", 1234, b, "v1", "sig"))
	assert.Equal(t, "a retention purge removed rows of a broken audit chain (first broken #3, row break; 2 purge(s)); "+
		"the signed retention anchor at #9 keeps the break, and the removed rows can no longer be re-verified (ADR-134 segment restart)",
		purgedBreakReason(9, b))
}

func TestAuditRetentionAnchorV4_ParseRoundTripAndMalformed(t *testing.T) {
	t.Parallel()
	b := storage.AuditPurgedBreak{FirstBrokenID: 3, Kind: "link", Purges: 1}
	for _, dep := range []string{"", "dep-A"} {
		a, ok := parseAuditRetentionAnchor(auditRetentionAnchorValueV4(dep, 9, "p", "e", 4, b, "v1", "sig"))
		require.True(t, ok, dep)
		assert.Equal(t, storedRetentionAnchor{layout: "v4", deployment: dep, brk: &b, rowID: 9, prevHash: "p", entryHash: "e",
			purged: 4, keyVersion: "v1", sig: "sig"}, a)
	}
	for _, val := range []string{
		"v4\x1fdep A\x1f9\x1fp\x1fe\x1f4\x1f3\x1frow\x1f1\x1fv1\x1fsig",  // deployment id
		"v4\x1fdep-A\x1f9\x1fp\x1fe\x1f4\x1f0\x1frow\x1f1\x1fv1\x1fsig",  // first broken 0
		"v4\x1fdep-A\x1f9\x1fp\x1fe\x1f4\x1fx\x1frow\x1f1\x1fv1\x1fsig",  // first broken not a number
		"v4\x1fdep-A\x1f9\x1fp\x1fe\x1f4\x1f3\x1fgap\x1f1\x1fv1\x1fsig",  // kind
		"v4\x1fdep-A\x1f9\x1fp\x1fe\x1f4\x1f3\x1frow\x1f0\x1fv1\x1fsig",  // purges 0
		"v4\x1fdep-A\x1f9\x1fp\x1fe\x1f-1\x1f3\x1frow\x1f1\x1fv1\x1fsig", // purged count
		"v4\x1fdep-A\x1f0\x1fp\x1fe\x1f4\x1f3\x1frow\x1f1\x1fv1\x1fsig",  // row id
		"v4\x1fdep-A\x1f9\x1fp\x1fe\x1f4\x1f3\x1frow\x1fv1\x1fsig",       // a field short
	} {
		_, ok := parseAuditRetentionAnchor(val)
		assert.False(t, ok, "%q", val)
	}
}

// The signature covers the purged break: an anchor whose break was edited
// out or changed does not authenticate, so it is ignored (walk from genesis).
func TestAuditRetentionAnchorV4_SignatureCoversTheBreak(t *testing.T) {
	t.Parallel()
	c, _ := newCheckpointCore(t)
	b := storage.AuditPurgedBreak{FirstBrokenID: 3, Kind: "row", Purges: 1}
	a := storedRetentionAnchor{layout: "v4", brk: &b, rowID: 9, prevHash: "p", entryHash: "e", purged: 4, keyVersion: "v1"}
	a.sig = c.expectedRetentionAnchorSig(a)
	for _, edit := range []storage.AuditPurgedBreak{
		{FirstBrokenID: 4, Kind: "row", Purges: 1},
		{FirstBrokenID: 3, Kind: "link", Purges: 1},
		{FirstBrokenID: 3, Kind: "row", Purges: 2},
	} {
		e := a
		e.brk = &edit
		assert.NotEqual(t, a.sig, c.expectedRetentionAnchorSig(e), "%+v", edit)
	}
	// The same fields without the break (a v2 value) carry another signature.
	v2 := a
	v2.layout, v2.brk = "v2", nil
	assert.NotEqual(t, a.sig, c.expectedRetentionAnchorSig(v2))
}

func TestNextPurgedBreak(t *testing.T) {
	t.Parallel()
	id := func(v uint) *uint { return &v }
	carried := &storage.AuditChainAnchor{PurgedBreak: &storage.AuditPurgedBreak{FirstBrokenID: 2, Kind: "link", Purges: 1}}
	for _, tc := range []struct {
		name string
		prev *storage.AuditChainAnchor
		walk *storage.AuditChainVerification
		keep uint
		want *storage.AuditPurgedBreak
	}{
		{"no walk (no key)", nil, nil, 6, nil},
		{"valid", nil, &storage.AuditChainVerification{Valid: true}, 6, nil},
		{"row in the removed range", nil, &storage.AuditChainVerification{FirstBrokenID: id(3)}, 6, &storage.AuditPurgedBreak{FirstBrokenID: 3, Kind: "row", Purges: 1}},
		{"link in the removed range", nil, &storage.AuditChainVerification{FirstBrokenID: id(4), LinkBroken: true}, 6, &storage.AuditPurgedBreak{FirstBrokenID: 4, Kind: "link", Purges: 1}},
		{"survivor's link (its predecessor was removed)", nil, &storage.AuditChainVerification{FirstBrokenID: id(6), LinkBroken: true}, 6, &storage.AuditPurgedBreak{FirstBrokenID: 6, Kind: "link", Purges: 1}},
		{"survivor's own row stays and breaks the walk", nil, &storage.AuditChainVerification{FirstBrokenID: id(6)}, 6, nil},
		{"after the survivor", nil, &storage.AuditChainVerification{FirstBrokenID: id(8), LinkBroken: true}, 6, nil},
		// A broken walk that names no row fails closed: a link break at the
		// walk's first row (the previous anchor's), or keep without one.
		{"broken before any row (id 0)", nil, &storage.AuditChainVerification{FirstBrokenID: id(0)}, 6, &storage.AuditPurgedBreak{FirstBrokenID: 6, Kind: "link", Purges: 1}},
		{"broken, no id", nil, &storage.AuditChainVerification{}, 6, &storage.AuditPurgedBreak{FirstBrokenID: 6, Kind: "link", Purges: 1}},
		{"broken, no id, from an anchor", &storage.AuditChainAnchor{RowID: 2}, &storage.AuditChainVerification{}, 6, &storage.AuditPurgedBreak{FirstBrokenID: 2, Kind: "link", Purges: 1}},
		{"carried plus a break with no id", carried, &storage.AuditChainVerification{}, 6, &storage.AuditPurgedBreak{FirstBrokenID: 2, Kind: "link", Purges: 2}},
		{"carried, nothing new", carried, &storage.AuditChainVerification{Valid: true}, 6, &storage.AuditPurgedBreak{FirstBrokenID: 2, Kind: "link", Purges: 1}},
		{"carried, no walk", carried, nil, 6, &storage.AuditPurgedBreak{FirstBrokenID: 2, Kind: "link", Purges: 1}},
		{"carried plus a new break", carried, &storage.AuditChainVerification{FirstBrokenID: id(5)}, 6, &storage.AuditPurgedBreak{FirstBrokenID: 2, Kind: "link", Purges: 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, nextPurgedBreak(tc.prev, tc.walk, tc.keep))
		})
	}
	assert.Equal(t, int64(1), carried.PurgedBreak.Purges, "the previous anchor is not changed in place")
}

func prbAnchorValue(t *testing.T, db *gorm.DB) string {
	t.Helper()
	var row models.SystemMetadata
	require.NoError(t, db.Where(&models.SystemMetadata{Key: auditRetentionAnchorKey}).First(&row).Error)
	return row.Value
}

// prbProductionTriggers installs the anchor-layout trigger production puts on
// PostgreSQL (store.EnsureAuditRetentionAnchorTrigger; a no-op on SQLite):
// fcRun's PG schema is AutoMigrate only, and an anchor write that only passes
// without that trigger proves nothing about production (REVIEW-5967 F1).
func prbProductionTriggers(t *testing.T, e *fcEnv) {
	t.Helper()
	require.NoError(t, store.EnsureAuditRetentionAnchorTrigger(e.db))
}

// prbForgeOldestRow changes the description of the oldest surviving row; the
// stored hashes stay, so the walk breaks at that row.
func prbForgeOldestRow(t *testing.T, e *fcEnv) uint {
	t.Helper()
	var first models.AuditEvent
	require.NoError(t, e.db.Order("id ASC").First(&first).Error)
	require.NoError(t, e.db.Model(&models.AuditEvent{}).Where("id = ?", first.ID).Update("description", "forged").Error)
	return first.ID
}

// prbPurgeAll moves the clock sixty days on, logs three fresh events and runs
// the 30-day purge, which removes every earlier row. The clock starts from the
// wall clock at the latest: some system rows (the verification state's
// initialisation) carry the wall-clock time.
func prbPurgeAll(t *testing.T, e *fcEnv, c *KeyorixCore) {
	t.Helper()
	e.clk.t = maxTime(e.clk.t, time.Now().UTC()).AddDate(0, 0, 60)
	logIncrEvents(t, c, e.clk, 3)
	res, err := c.PurgeAuditLogs(context.Background(), AuditLogRetentionConfig{RetentionDays: 30})
	require.NoError(t, err, "retention is a legal duty: the purge still runs on a broken chain")
	require.Positive(t, res.DeletedCount)
}

// prbAssertNeverValid: the full walk, the API's incremental report after
// scheduler ticks, and the posture status (persisted state) never read valid.
func prbAssertNeverValid(t *testing.T, e *fcEnv, c *KeyorixCore, firstBroken uint) {
	t.Helper()
	v, err := c.VerifyAuditChain(context.Background())
	require.NoError(t, err)
	require.False(t, v.Valid, "the full walk reads valid after a purge of a broken chain")
	require.NotNil(t, v.FirstBrokenID)
	assert.Equal(t, firstBroken, *v.FirstBrokenID)
	assert.Contains(t, v.Reason, "a retention purge removed rows of a broken audit chain")
	r := aktSettle(t, e, c)
	assert.NotEqual(t, AuditVerifyStatusValid, r.Status, "the incremental status reads valid: %s", r.Reason)
	assert.False(t, r.Valid)
	p, err := c.AuditVerificationStatus(context.Background())
	require.NoError(t, err)
	assert.NotEqual(t, AuditVerifyStatusValid, p.Status, "the posture status reads valid: %s", p.Reason)
}

// The purge keeps the break; a later healthy purge carries it unchanged; a
// key change (rotate-kek, migrate-provider) re-signs it under the new key.
func TestPurgedBreak_SurvivesLaterPurgesAndKeyChange(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		prbProductionTriggers(t, e)
		ctx := context.Background()
		fcCertify(t, e)
		forged := prbForgeOldestRow(t, e)
		prbPurgeAll(t, e, e.c)

		a, err := e.c.loadAuditRetentionAnchor(ctx)
		require.NoError(t, err)
		require.NotNil(t, a)
		require.Equal(t, &storage.AuditPurgedBreak{FirstBrokenID: forged, Kind: "row", Purges: 1}, a.PurgedBreak)
		assert.Equal(t, "v4", prbAnchorValue(t, e.db)[:2])
		assert.Equal(t, int64(1), countEventsLike(t, e.db, "system.audit_purge", "%first broken #%"), "the purge's own audit row names the break")
		prbAssertNeverValid(t, e, e.c, forged)

		prbPurgeAll(t, e, e.c)
		a, err = e.c.loadAuditRetentionAnchor(ctx)
		require.NoError(t, err)
		require.NotNil(t, a)
		assert.Equal(t, &storage.AuditPurgedBreak{FirstBrokenID: forged, Kind: "row", Purges: 1}, a.PurgedBreak,
			"a later purge of healthy rows carries the break unchanged")
		prbAssertNeverValid(t, e, e.c, forged)

		c2 := aktRotate(t, e)
		a, err = c2.loadAuditRetentionAnchor(ctx)
		require.NoError(t, err)
		require.NotNil(t, a, "the key change re-signed the anchor under the new key")
		assert.Equal(t, &storage.AuditPurgedBreak{FirstBrokenID: forged, Kind: "row", Purges: 1}, a.PurgedBreak)
		assert.Contains(t, prbAnchorValue(t, e.db), "\x1fv2\x1f")
		prbAssertNeverValid(t, e, c2, forged)
	})
}

// A database writer who puts back the anchor signed by an earlier healthy
// purge (a genuine, authenticated v2 value) does not get a valid chain: the
// rows it named are gone. On PostgreSQL the healthy v2 anchor becomes v4
// under the production trigger (the F1 path), and the writer deletes the row
// and inserts the old value, which the UPDATE trigger does not see.
func TestPurgedBreak_ReplayedPreBreakAnchorIsNotValid(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		prbProductionTriggers(t, e)
		fcCertify(t, e)
		prbPurgeAll(t, e, e.c)
		old := prbAnchorValue(t, e.db)
		require.Equal(t, "v2", old[:2], "precondition: a healthy purge writes the v2 layout")
		forged := prbForgeOldestRow(t, e)
		prbPurgeAll(t, e, e.c)
		require.Equal(t, "v4", prbAnchorValue(t, e.db)[:2])

		require.NoError(t, e.db.Where(&models.SystemMetadata{Key: auditRetentionAnchorKey}).Delete(&models.SystemMetadata{}).Error)
		require.NoError(t, e.db.Create(&models.SystemMetadata{Key: auditRetentionAnchorKey, Value: old}).Error)
		v, err := e.c.VerifyAuditChain(context.Background())
		require.NoError(t, err)
		assert.False(t, v.Valid, "a replayed pre-break anchor made the chain read valid (first forged row #%d)", forged)
	})
}

// No false positive: a purge of a healthy chain writes no break and the chain
// stays valid (the v2 layout, byte-compatible with older binaries).
func TestPurgedBreak_HealthyPurgeWritesNoBreak(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		prbProductionTriggers(t, e)
		fcCertify(t, e)
		prbPurgeAll(t, e, e.c)
		prbPurgeAll(t, e, e.c)
		a, err := e.c.loadAuditRetentionAnchor(context.Background())
		require.NoError(t, err)
		require.NotNil(t, a)
		assert.Nil(t, a.PurgedBreak)
		assert.Equal(t, "v2", prbAnchorValue(t, e.db)[:2])
		aktAssertValid(t, e, e.c)
	})
}

func countEventsLike(t *testing.T, db *gorm.DB, eventType, descLike string) int64 {
	t.Helper()
	var n int64
	require.NoError(t, db.Model(&models.AuditEvent{}).Where("event_type = ? AND description LIKE ?", eventType, descLike).Count(&n).Error)
	return n
}

// The v4 anchor is bound like v3: it seeds the walk only on the deployment
// that wrote it (empty: an unbound server), and it carries the break there.
func TestPurgedBreak_V4AnchorDeploymentBound(t *testing.T) {
	deploymentCoreBackends(t, func(t *testing.T, c *KeyorixCore) {
		ctx := context.Background()
		brk := &storage.AuditPurgedBreak{FirstBrokenID: 3, Kind: "row", Purges: 1}
		load := func() *storage.AuditChainAnchor {
			a, err := c.loadAuditRetentionAnchor(ctx)
			require.NoError(t, err)
			return a
		}
		setAuditDeployment(c, "dep-A")
		require.NoError(t, c.persistAuditRetentionAnchor(ctx, c.storage, 5, "prev", "entry", 4, brk, 0))
		a := load()
		require.NotNil(t, a, "this deployment's anchor")
		assert.Equal(t, brk, a.PurgedBreak)
		setAuditDeployment(c, "dep-B")
		assert.Nil(t, load(), "an anchor of another deployment is no seed point")
		setAuditDeployment(c, "")
		assert.Nil(t, load(), "a bound v4 anchor on an unbound server")

		require.NoError(t, c.persistAuditRetentionAnchor(ctx, c.storage, 5, "prev", "entry", 4, brk, 0))
		a = load()
		require.NotNil(t, a, "an unbound v4 anchor on an unbound server")
		assert.Equal(t, brk, a.PurgedBreak)
		setAuditDeployment(c, "dep-A")
		assert.Nil(t, load(), "an unbound v4 anchor on a bound server")
	})
}

// REVIEW-5967 F3: a purge with no authenticated previous anchor (here: run
// before the checkpoint key was configured) does not get re-anchored by the
// next keyed purge. That purge walks from genesis, breaks at the first
// survivor's link (its predecessor went with the unkeyed purge) and signs a
// purged break: fail-closed, because re-anchoring would let a database writer
// launder a break by deleting the anchor. The server's log texts say so.
func TestPurgedBreak_UnanchoredPurgeThenKeyedPurgeRecordsBreak(t *testing.T) {
	ctx := context.Background()
	c, db, fixed := newReanchorTestCore(t)
	c.SetAuditCheckpointKey(nil, "")
	for i := range 5 {
		logChainedEvent(t, c, "secret.read", fixed.AddDate(0, 0, -90).Add(time.Duration(i)*time.Second))
	}
	var firstAfterUnkeyed uint
	for i := range 5 {
		ev := logChainedEvent(t, c, "secret.read", fixed.AddDate(0, 0, -50).Add(time.Duration(i)*time.Second))
		if i == 0 {
			firstAfterUnkeyed = ev.ID
		}
	}
	for i := range 3 {
		logChainedEvent(t, c, "secret.read", fixed.Add(-time.Hour+time.Duration(i)*time.Second))
	}
	_, err := c.PurgeAuditLogs(ctx, AuditLogRetentionConfig{RetentionDays: 60})
	require.NoError(t, err)
	_, ok, err := c.storage.GetSystemMetadata(ctx, auditRetentionAnchorKey)
	require.NoError(t, err)
	require.False(t, ok, "precondition: the unkeyed purge wrote no anchor")

	c.SetAuditCheckpointKey([]byte("reanchor-test-key-32-bytes-long"), "v1")
	_, err = c.PurgeAuditLogs(ctx, AuditLogRetentionConfig{RetentionDays: 30})
	require.NoError(t, err)
	assert.Equal(t, "v4", prbAnchorValue(t, db)[:2])
	a, err := c.loadAuditRetentionAnchor(ctx)
	require.NoError(t, err)
	require.NotNil(t, a)
	assert.Equal(t, &storage.AuditPurgedBreak{FirstBrokenID: firstAfterUnkeyed, Kind: "link", Purges: 1}, a.PurgedBreak)
	v, err := c.VerifyAuditChain(ctx)
	require.NoError(t, err)
	assert.False(t, v.Valid, "the keyed purge re-anchored a trail it could not verify")
	assert.Contains(t, v.Reason, "a retention purge removed rows of a broken audit chain")
}
