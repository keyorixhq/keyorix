package admin

// RESTORE-FLOOR-TAILS-1 (#5426): an --allow-rollback override never sets the
// restored audit id floor, or the head it records, below the destination
// database's own newest audit id, whichever reference set the gap.
//
// Not t.Parallel(): package-level cobra flag vars.

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
)

func TestCheckRollbackProtection_OverrideFloorNeverBelowDestination(t *testing.T) {
	resetBackupRestoreFlags(t)
	// The archive certifies 80 events through #100 (ids skip); its staged
	// table ends at #100. The destination reaches #150, 50 substantive events
	// past the archive. A witness or anchor certifies 140 events through
	// #140: a larger signed gap (60) than the raw one, but an older head.
	archive := auditverify.EncodeHighWater(&auditverify.Checkpoint{ChainedEvents: 80, HeadID: 100, HeadHash: "aa", KeyVersion: "v1"}, "sig")
	at140 := &auditverify.Checkpoint{ChainedEvents: 140, HeadID: 140, HeadHash: "bb", KeyVersion: "v1"}

	assertFloor := func(t *testing.T, out rollbackCheckOutcome, want int64) {
		t.Helper()
		assert.True(t, out.overrodeRollback)
		assert.GreaterOrEqual(t, out.auditIDFloor, want, "auditIDFloor below the destination's own newest id")
		assert.GreaterOrEqual(t, out.knownHead, want, "knownHead below the destination's own newest id")
	}

	t.Run("witness gap larger than the destination's", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "secrets.db")
		_, err := auditverify.WriteWitnessIfHigher(auditverify.WitnessPath(dbPath), auditverify.EncodeHighWater(at140, "sig"))
		require.NoError(t, err)
		restoreAllowRollback = true
		out, err := checkRollbackProtection(archive, dbPath, 150, 100, 50)
		require.NoError(t, err)
		assert.Equal(t, int64(60), out.gapEvents, "the witness's signed gap is still the one reported")
		assertFloor(t, out, 150)
	})

	t.Run("anchor gap larger than the destination's", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "secrets.db")
		anchors := &restoreAnchors{newest: &restoreAnchorFile{path: "a.json", dir: "d", cp: at140}}
		restoreAllowRollback = true
		out, err := checkRollbackProtectionAnchored(archive, dbPath, 150, 100, 50, anchors)
		require.NoError(t, err)
		assert.Equal(t, int64(60), out.gapEvents)
		assertFloor(t, out, 150)
	})

	t.Run("seal on the host, destination one bookkeeping event ahead", func(t *testing.T) {
		// admin backup writes admin.backup_created after its snapshot, so the
		// destination's #101 is not substantive; it is still an id the
		// destination used and the restored trail must not hand out again.
		dbPath := filepath.Join(t.TempDir(), "secrets.db")
		sealed := auditverify.EncodeHighWater(&auditverify.Checkpoint{ChainedEvents: 60, HeadID: 90, HeadHash: "cc", KeyVersion: "v1",
			Seals: 1, SealDigest: "dd"}, "sig")
		_, err := auditverify.WriteWitnessIfHigher(auditverify.WitnessPath(dbPath), sealed)
		require.NoError(t, err)
		restoreAllowRollback = true
		out, err := checkRollbackProtection(archive, dbPath, 101, 100, 0)
		require.NoError(t, err)
		assertFloor(t, out, 101)
	})

	t.Run("anchor under an unheld seal list, destination one bookkeeping event ahead", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "secrets.db")
		anchors := &restoreAnchors{archiveSeals: 0, unbound: &restoreAnchorFile{path: "a.json", dir: "d",
			cp: &auditverify.Checkpoint{ChainedEvents: 8, HeadID: 95, HeadHash: "ee", KeyVersion: "v1"}}}
		restoreAllowRollback = true
		out, err := checkRollbackProtectionAnchored(archive, dbPath, 101, 100, 0, anchors)
		require.NoError(t, err)
		assertFloor(t, out, 101)
	})
}
