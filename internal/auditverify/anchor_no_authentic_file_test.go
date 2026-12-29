package auditverify_test

// B4 of FABLE-INFOSEC-AUDIT-1 (INFOSEC-AUDIT-ANCHOR-1): once publication has
// been on, a directory whose files all fail to authenticate under the current
// key reads BROKEN, like an emptied one (anchor_marker_foreign_file_test.go
// has the foreign-epoch and garbage cases). The one exception is a checkpoint
// key change: until the newest checkpoint is re-published under the new key
// the directory holds only anchors under the key the completed transition
// replaced, and the start's catch-up must still be allowed to publish (a
// BROKEN read keeps the directory as found).
//
// Not parallel: a full verification takes the cross-replica advisory lock,
// which is database-wide on PostgreSQL (see rollback_anchor_dir_test.go).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core"
)

// keyChangedUnderAnchors publishes under v1 with the marker, then rotates the
// checkpoint key to v2 the way rotate-kek does (prepare on the v1 process,
// complete on a v2 process). The directory still holds only v1 anchors.
func keyChangedUnderAnchors(t *testing.T, e *truncEnv) string {
	t.Helper()
	e.log(5, 0)
	_, _, err := e.core.WriteAuditCheckpoint(e.ctx)
	require.NoError(t, err)
	dir := t.TempDir()
	c1 := e.restartedCoreWithAnchors(dir)
	require.EqualValues(t, 1, e.count(markerCountSQL), "test premise: the marker is in the trail")
	require.NoError(t, c1.PrepareAuditKeyTransition(e.ctx, ktKey2, "v2"))
	c2 := core.NewKeyorixCore(e.local)
	c2.SetAuditCheckpointKey(ktKey2, "v2")
	done, err := c2.CompleteAuditKeyTransition(e.ctx)
	require.NoError(t, err)
	require.True(t, done, "test premise: the key transition completed")
	return dir
}

// v2CoreWithAnchors is a server process started with the new key.
func (e *truncEnv) v2CoreWithAnchors(dir string) *core.KeyorixCore {
	e.t.Helper()
	c := core.NewKeyorixCore(e.local)
	c.SetAuditCheckpointKey(ktKey2, "v2")
	c.SetAuditIncrementalVerification(time.Minute, 4)
	c.SeedAuditWatermark(e.ctx)
	c.SetAuditAnchorPublisher(auditanchor.New(dir))
	require.NoError(e.t, c.StartAuditAnchorPublication(e.ctx))
	return c
}

func readOnly(t *testing.T, dir string) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root writes into a mode-0500 directory; the catch-up would re-publish the anchor")
	}
	require.NoError(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
}

func incremental(t *testing.T, e *truncEnv, c *core.KeyorixCore) *core.AuditVerifyReport {
	t.Helper()
	e.fullVerification(c) // the pending-first-walk not_proven otherwise masks the anchor verdict
	r, err := c.VerifyAuditChainIncremental(e.ctx)
	require.NoError(t, err)
	return r
}

// The window closes on its own: the first start under the new key reads the
// replaced key's anchors as not_proven, so the catch-up publishes the newest
// checkpoint under v2 and the chain reads valid.
func TestAnchorRead_AfterKeyChange_CatchUpRepublishes_Valid(t *testing.T) {
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		dir := keyChangedUnderAnchors(t, e)
		c := e.v2CoreWithAnchors(dir)
		r := incremental(t, e, c)
		require.Equal(t, core.AuditVerifyStatusValid, r.Status, "%s %s", r.Reason, r.NotProvenReason)
		b, err := auditverify.ReadAnchorDir(dir)
		require.NoError(t, err)
		require.Len(t, b.Files, 2, "the catch-up published the v2 anchor next to the v1 one")
	})
}

// While the directory cannot be written, the replaced key's anchors keep the
// read at not_proven, naming the key change.
func TestAnchorRead_AfterKeyChange_OnlyReplacedKeyAnchors_NotProven(t *testing.T) {
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		dir := keyChangedUnderAnchors(t, e)
		readOnly(t, dir)
		r := incremental(t, e, e.v2CoreWithAnchors(dir))
		require.Equal(t, core.AuditVerifyStatusNotProven, r.Status, "%s %s", r.Reason, r.NotProvenReason)
		require.Contains(t, r.NotProvenReason, `the key version "v1" the completed key transition replaced`)
	})
}

// The exception names one key version: a file under any other one does not
// excuse the directory after a key change.
func TestAnchorRead_AfterKeyChange_OnlyUnrelatedKeyAnchor_Broken(t *testing.T) {
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		dir := keyChangedUnderAnchors(t, e)
		files, err := os.ReadDir(dir)
		require.NoError(t, err)
		for _, f := range files {
			require.NoError(t, os.Remove(filepath.Join(dir, f.Name())))
		}
		b := *e.anchorBundle()
		b.KeyVersion = "v0"
		b.Signature = auditverify.SignCheckpoint(&auditverify.Checkpoint{ChainedEvents: b.ChainedEvents, HeadID: b.HeadID, HeadHash: b.HeadHash, KeyVersion: b.KeyVersion},
			[]byte(strings.Repeat("k", 32)))
		_, err = auditverify.PublishAnchorFile(dir, &b)
		require.NoError(t, err)
		readOnly(t, dir)
		r := incremental(t, e, e.v2CoreWithAnchors(dir))
		require.Equal(t, core.AuditVerifyStatusBroken, r.Status, "%s %s", r.Reason, r.NotProvenReason)
		require.Contains(t, r.Reason, "anchor publication has been on since audit event #")
	})
}

// An anchor from before an accepted loss authenticates under a prefix of the
// seal list: it is this deployment's, so a directory left with only such
// anchors (the post-seal ones not published, or lost) is not the emptied
// directory B4 reads BROKEN.
func TestAnchorRead_OnlyPreSealAnchor_NotBroken(t *testing.T) {
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		dir := t.TempDir()
		e.sealAfterSnapshot(dir)
		d, err := auditverify.ReadAnchorDir(dir)
		require.NoError(t, err)
		oldest := d.Files[0]
		for _, f := range d.Files[1:] {
			require.NotNil(t, f.Bundle, f.Problem)
			if f.Bundle.HeadID < oldest.Bundle.HeadID {
				oldest = f
			}
		}
		for _, f := range d.Files {
			if f.Path != oldest.Path {
				require.NoError(t, os.Remove(f.Path))
			}
		}
		readOnly(t, dir)
		r := incremental(t, e, e.restartedCoreWithAnchors(dir))
		require.NotEqual(t, core.AuditVerifyStatusBroken, r.Status, "%s %s", r.Reason, r.NotProvenReason)
		require.Contains(t, r.NotProvenReason, "none of the 1 anchor files")
	})
}

// plantOnlyReplacedKeyFile empties dir and leaves one file named under the
// replaced key version "v1" with a junk signature: the name is public (every
// anchor file the attacker deletes carries it).
func plantOnlyReplacedKeyFile(t *testing.T, e *truncEnv, dir string) {
	t.Helper()
	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, f := range files {
		require.NoError(t, os.Remove(filepath.Join(dir, f.Name())))
	}
	b := *e.anchorBundle()
	b.KeyVersion = "v1"
	b.Signature = strings.Repeat("0", 64)
	_, err = auditverify.PublishAnchorFile(dir, &b)
	require.NoError(t, err)
}

const republishedRowSQL = "SELECT COUNT(*) FROM system_metadata WHERE key = 'audit_anchor_republished'"
const republishedEventSQL = "SELECT COUNT(*) FROM audit_events WHERE event_type = 'system.audit_anchor_republished'"

// The replaced-key exception lasts only until the first anchor under the new
// key is published (M1 of REVIEW-6278-DEEP-1). After that, deleting every
// file and planting one under the replaced key version reads BROKEN, and the
// start publishes nothing into the directory (a not_proven read would let the
// catch-up launder a rolled-back head into a fresh authentic anchor).
func TestAnchorRead_AfterKeyChange_WindowClosed_PlantedReplacedKeyFile_Broken(t *testing.T) {
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		dir := keyChangedUnderAnchors(t, e)
		e.v2CoreWithAnchors(dir) // the catch-up publishes under v2: the window closes
		plantOnlyReplacedKeyFile(t, e, dir)
		r := incremental(t, e, e.v2CoreWithAnchors(dir))
		require.Equal(t, core.AuditVerifyStatusBroken, r.Status, "%s %s", r.Reason, r.NotProvenReason)
		require.Contains(t, r.Reason, "anchor publication has been on since audit event #")
		files, err := os.ReadDir(dir)
		require.NoError(t, err)
		require.Len(t, files, 1, "nothing was published into the directory")
		require.EqualValues(t, 1, e.count(republishedRowSQL), "the re-publication is recorded once")
		require.EqualValues(t, 1, e.count(republishedEventSQL), "the re-publication event is in the trail once")
	})
}

// Deleting the MACed row does not reopen the window: the in-chain event still
// records the re-publication (removing the event breaks the chain).
func TestAnchorRead_AfterKeyChange_WindowClosed_RecordRowDeleted_Broken(t *testing.T) {
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		dir := keyChangedUnderAnchors(t, e)
		e.v2CoreWithAnchors(dir)
		plantOnlyReplacedKeyFile(t, e, dir)
		e.exec("DELETE FROM system_metadata WHERE key = 'audit_anchor_republished'")
		r := incremental(t, e, e.v2CoreWithAnchors(dir))
		require.Equal(t, core.AuditVerifyStatusBroken, r.Status, "%s %s", r.Reason, r.NotProvenReason)
		require.Contains(t, r.Reason, "anchor publication has been on since audit event #")
	})
}
