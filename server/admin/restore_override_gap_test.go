package admin

// RESTORE-ANCHOR-SAMEDIR-1 (#5220): the gap an --allow-rollback override past
// an anchor or a seal records in the audit trail.
//
// Not t.Parallel(): package-level cobra flag vars.

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
)

// The recorded gap of an --allow-rollback override past a seal or past an
// anchor under a seal list the archive does not hold is the distance between
// the newest known head and the archive's head. Event counts cannot be
// compared across an accepted loss (it lowers them); head ids only grow.
func TestCheckRollbackProtection_OverrideRecordsHeadDistance(t *testing.T) {
	resetBackupRestoreFlags(t)
	archiveCP := &auditverify.Checkpoint{ChainedEvents: 100, HeadID: 100, HeadHash: "aa", KeyVersion: "v1"}
	archive := auditverify.EncodeHighWater(archiveCP, "sig")

	t.Run("seal on the host", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "secrets.db")
		sealed := auditverify.EncodeHighWater(&auditverify.Checkpoint{ChainedEvents: 90, HeadID: 160, HeadHash: "bb", KeyVersion: "v1",
			Seals: 1, SealDigest: "cc"}, "sig")
		_, err := auditverify.WriteWitnessIfHigher(auditverify.WitnessPath(dbPath), sealed)
		require.NoError(t, err)
		restoreAllowRollback = true
		out, err := checkRollbackProtection(archive, dbPath, 0, 0, 0)
		require.NoError(t, err)
		assert.True(t, out.overrodeRollback)
		assert.Equal(t, int64(60), out.gapEvents, "witness head #160 minus archive head #100, not the floor of 1")
		assert.Equal(t, int64(160), out.knownHead)
		assert.Equal(t, int64(100), out.archiveHead)
	})

	t.Run("anchor under an unheld seal list", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "secrets.db")
		anchors := &restoreAnchors{archiveSeals: 0, unbound: &restoreAnchorFile{path: "a.json", dir: "d",
			cp: &auditverify.Checkpoint{ChainedEvents: 8, HeadID: 175, HeadHash: "dd", KeyVersion: "v1"}}}
		restoreAllowRollback = true
		out, err := checkRollbackProtectionAnchored(archive, dbPath, 0, 0, 0, anchors)
		require.NoError(t, err)
		assert.True(t, out.overrodeRollback)
		assert.Equal(t, int64(75), out.gapEvents, "anchor head #175 minus archive head #100, not the floor of 1")
		assert.Equal(t, int64(175), out.knownHead)
		assert.Equal(t, int64(100), out.archiveHead)
	})

	t.Run("destination gap still wins when larger", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "secrets.db")
		sealed := auditverify.EncodeHighWater(&auditverify.Checkpoint{ChainedEvents: 90, HeadID: 110, HeadHash: "bb", KeyVersion: "v1",
			Seals: 1, SealDigest: "cc"}, "sig")
		_, err := auditverify.WriteWitnessIfHigher(auditverify.WitnessPath(dbPath), sealed)
		require.NoError(t, err)
		restoreAllowRollback = true
		out, err := checkRollbackProtection(archive, dbPath, 500, 100, 400)
		require.NoError(t, err)
		assert.Equal(t, int64(400), out.gapEvents)
		assert.Equal(t, int64(500), out.knownHead, "the destination's MAX(id) #500, not the witness head #110")
		assert.Equal(t, int64(100), out.archiveHead)
	})

	t.Run("destination head wins over an anchor under an unheld seal list", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "secrets.db")
		anchors := &restoreAnchors{archiveSeals: 0, unbound: &restoreAnchorFile{path: "a.json", dir: "d",
			cp: &auditverify.Checkpoint{ChainedEvents: 8, HeadID: 175, HeadHash: "dd", KeyVersion: "v1"}}}
		restoreAllowRollback = true
		out, err := checkRollbackProtectionAnchored(archive, dbPath, 500, 100, 400, anchors)
		require.NoError(t, err)
		assert.True(t, out.overrodeRollback)
		assert.Equal(t, int64(400), out.gapEvents)
		assert.Equal(t, int64(500), out.knownHead, "the destination's MAX(id) #500, not the anchor head #175")
		assert.Equal(t, int64(100), out.archiveHead)
	})

	t.Run("floor of one when nothing is comparable", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "secrets.db")
		sealed := auditverify.EncodeHighWater(&auditverify.Checkpoint{ChainedEvents: 90, HeadID: 100, HeadHash: "bb", KeyVersion: "v1",
			Seals: 1, SealDigest: "cc"}, "sig")
		_, err := auditverify.WriteWitnessIfHigher(auditverify.WitnessPath(dbPath), sealed)
		require.NoError(t, err)
		restoreAllowRollback = true
		out, err := checkRollbackProtection(archive, dbPath, 0, 0, 0)
		require.NoError(t, err)
		assert.Equal(t, int64(1), out.gapEvents)
		assert.Equal(t, int64(100), out.knownHead)
		assert.Equal(t, int64(100), out.archiveHead)
	})
}
