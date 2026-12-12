package admin

// #5426: with --allow-rollback the audit id floor and the newest known head
// include the destination database's own MAX(id), also when a witness or an
// anchor sets the gap. Before the fix the witness or anchor head replaced the
// destination's head: new rows reused the replaced database's ids above the
// witness head, and the override event understated the head.
//
// Not t.Parallel(): package-level cobra flag vars and chdir.

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestCheckRollbackProtection_FloorIncludesDestinationAboveWitness(t *testing.T) {
	resetBackupRestoreFlags(t)
	restoreAllowRollback = true

	t.Run("witness sets the gap (issue repro)", func(t *testing.T) {
		// Archive checkpointed through #50, its raw head #100; destination
		// MAX(id) #150 (50 substantive events past the archive); witness at
		// 140 events through #140, a larger certified gap than the raw one.
		archive := auditverify.EncodeHighWater(&auditverify.Checkpoint{ChainedEvents: 50, HeadID: 50, HeadHash: "aa", KeyVersion: "v1"}, "sig")
		dbPath := filepath.Join(t.TempDir(), "secrets.db")
		_, err := auditverify.WriteWitnessIfHigher(auditverify.WitnessPath(dbPath), auditverify.EncodeHighWater(
			&auditverify.Checkpoint{ChainedEvents: 140, HeadID: 140, HeadHash: "bb", KeyVersion: "v1"}, "sig"))
		require.NoError(t, err)
		out, err := checkRollbackProtection(archive, dbPath, 150, 100, 50)
		require.NoError(t, err)
		require.True(t, out.overrodeRollback)
		assert.Equal(t, int64(90), out.gapEvents, "the witness's certified gap still sets the reported gap")
		assert.Equal(t, int64(150), out.auditIDFloor, "the destination's MAX(id) #150, not the witness head #140")
		assert.Equal(t, int64(150), out.knownHead)
		assert.Contains(t, rollbackOverrideEventText(out), "reaches through audit event #150 (archive head #100)")
	})

	t.Run("anchor sets the gap", func(t *testing.T) {
		archive := auditverify.EncodeHighWater(&auditverify.Checkpoint{ChainedEvents: 50, HeadID: 50, HeadHash: "aa", KeyVersion: "v1"}, "sig")
		dbPath := filepath.Join(t.TempDir(), "secrets.db")
		anchors := &restoreAnchors{newest: &restoreAnchorFile{path: "a.json", dir: "d",
			cp: &auditverify.Checkpoint{ChainedEvents: 140, HeadID: 140, HeadHash: "dd", KeyVersion: "v1"}}}
		out, err := checkRollbackProtectionAnchored(archive, dbPath, 150, 100, 50, anchors)
		require.NoError(t, err)
		require.True(t, out.overrodeRollback)
		assert.Equal(t, int64(150), out.auditIDFloor, "the destination's MAX(id) #150, not the anchor head #140")
		assert.Equal(t, int64(150), out.knownHead)
	})

	t.Run("seal override with only bookkeeping rows past the archive", func(t *testing.T) {
		// newerSubstantive is 0 (the rows past the archive are the admin tool's
		// own bookkeeping), yet they hold ids up to #170 in the replaced
		// database: the floor still keeps them vacant.
		archive := auditverify.EncodeHighWater(&auditverify.Checkpoint{ChainedEvents: 100, HeadID: 100, HeadHash: "aa", KeyVersion: "v1"}, "sig")
		dbPath := filepath.Join(t.TempDir(), "secrets.db")
		_, err := auditverify.WriteWitnessIfHigher(auditverify.WitnessPath(dbPath), auditverify.EncodeHighWater(
			&auditverify.Checkpoint{ChainedEvents: 90, HeadID: 160, HeadHash: "bb", KeyVersion: "v1", Seals: 1, SealDigest: "cc"}, "sig"))
		require.NoError(t, err)
		out, err := checkRollbackProtection(archive, dbPath, 170, 100, 0)
		require.NoError(t, err)
		require.True(t, out.overrodeRollback)
		assert.Equal(t, int64(170), out.auditIDFloor)
		assert.Equal(t, int64(170), out.knownHead)
	})

	t.Run("no override leaves no floor", func(t *testing.T) {
		archive := auditverify.EncodeHighWater(&auditverify.Checkpoint{ChainedEvents: 100, HeadID: 100, HeadHash: "aa", KeyVersion: "v1"}, "sig")
		out, err := checkRollbackProtection(archive, filepath.Join(t.TempDir(), "secrets.db"), 101, 100, 0)
		require.NoError(t, err)
		assert.False(t, out.overrodeRollback)
		assert.Zero(t, out.auditIDFloor)
	})
}

// A real --allow-rollback restore over a destination whose MAX(id) is above
// the witness head, then appends: no audit id of the restored database after
// the archive's head is an id the replaced database held, and the override
// event names the destination's head. SQLite and PostgreSQL
// (KEYORIX_TEST_PG_DSN).
func TestRollbackRestore_DestinationAboveWitness_NoIDReused(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		ctx := context.Background()
		// The archive certifies 10 events, its raw head is 30 rows later.
		e.events(t, 10)
		require.Equal(t, int64(10), e.checkpoint(t).ChainedEvents)
		e.events(t, 30)
		var archiveRaw int64
		require.NoError(t, e.srcDB(t).Raw("SELECT MAX(id) FROM audit_events").Scan(&archiveRaw).Error)
		archive := e.backup(t)

		// The destination holds rows well past the archive's raw head.
		e.destinationEvents(t, int(archiveRaw)+20)
		dst := e.rawDB(t, e.dstCfgPath)
		var replaced []int64
		require.NoError(t, dst.Raw("SELECT id FROM audit_events WHERE id > ? ORDER BY id", archiveRaw).Scan(&replaced).Error)
		require.NotEmpty(t, replaced)
		dstHead := replaced[len(replaced)-1]
		// The witness: a certified gap larger than the destination's raw gap,
		// a head between the archive's raw head and the destination's.
		witnessHead := archiveRaw + 10
		require.Greater(t, witnessHead-10, int64(len(replaced)), "precondition: the witness sets the gap")
		require.Less(t, witnessHead, dstHead, "precondition: the destination's head is above the witness head")
		e.writeWitness(t, witnessHead)
		if s, err := dst.DB(); err == nil {
			_ = s.Close()
		}

		restoreAllowRollback = true
		t.Cleanup(func() { restoreAllowRollback = false })
		out, err := e.restore(t, archive)
		require.NoError(t, err, "output:\n%s", out)

		cfg, err := config.Load(e.dstCfgPath)
		require.NoError(t, err)
		chdirTest(t, e.dstDir)
		st, err := createStorageClosedAtCleanup(t, cfg)
		require.NoError(t, err)
		ok := true
		for range 5 {
			require.NoError(t, st.LogAuditEvent(ctx, &models.AuditEvent{EventType: "secret.read",
				Description: "written after the rollback restore", Success: &ok, EventTime: time.Now().UTC()}))
		}
		closeTestStorage(st)

		restored := e.rawDB(t, e.dstCfgPath)
		var reused int64
		require.NoError(t, restored.Raw("SELECT COUNT(*) FROM audit_events WHERE id > ? AND id <= ?", archiveRaw, dstHead).Scan(&reused).Error)
		require.Zero(t, reused, "ids #%d..#%d belonged to the replaced database and must stay vacant after --allow-rollback", archiveRaw+1, dstHead)
		var override string
		require.NoError(t, restored.Raw("SELECT description FROM audit_events WHERE event_type = ?", "admin.restore_rollback_override").Scan(&override).Error)
		assert.Contains(t, override, fmt.Sprintf("reaches through audit event #%d", dstHead))
	})
}
