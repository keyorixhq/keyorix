package auditverify_test

// `verify-audit --anchor-dir` (ADR-127 §5.4, #5249): the offline verifier
// reads the anchor directories and reports a whole-trail rollback made while
// no server ran.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/auditverify"
)

// verifyDirs is the offline verdict with --anchor-dir dirs.
func (e *truncEnv) verifyDirs(key []byte, dirs ...string) *auditverify.Result {
	e.t.Helper()
	opts := auditverify.Options{CheckpointKey: key}
	for _, d := range dirs {
		ad, err := auditverify.ReadAnchorDir(d)
		require.NoError(e.t, err)
		opts.AnchorDirs = append(opts.AnchorDirs, ad)
	}
	r, err := auditverify.Verify(e.ctx, e.open(), opts)
	require.NoError(e.t, err)
	return r
}

// The issue's scenario offline: the trail restored to the snapshot reads
// VALID with the key alone and BROKEN with the server's anchor directory.
func TestAnchorDir_SnapshotRollback_Broken(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		dir := t.TempDir()
		e.core.SetAuditAnchorPublisher(auditanchor.New(dir))
		e.rollbackChain()
		require.Equal(t, auditverify.VerdictValid, e.verifyDirs(fixedCheckpointKey, dir).Verdict, "before the rollback the directory agrees with the trail")
		e.restoreSnapshot("s")

		require.Equal(t, auditverify.VerdictValid, e.verify(fixedCheckpointKey, nil).Verdict, "test premise: the key alone cannot see the rollback")
		r := e.verifyDirs(fixedCheckpointKey, dir)
		require.Equal(t, auditverify.VerdictBroken, r.Verdict, "%s", r.Reason)
	})
}

// Two replicas' directories are read together: the newest anchor of either
// is the reference.
func TestAnchorDir_PerReplicaDirsMerged(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		older, newer := t.TempDir(), t.TempDir()
		e.core.SetAuditAnchorPublisher(auditanchor.New(older))
		before, after := e.rollbackChain()
		// The second replica held the newer checkpoint only.
		_, err := auditverify.PublishAnchorFile(newer, after)
		require.NoError(t, err)
		names, err := os.ReadDir(older)
		require.NoError(t, err)
		for _, n := range names {
			if !strings.HasPrefix(n.Name(), "anchor-") || strings.HasPrefix(n.Name(), fmt.Sprintf("anchor-%d-", before.ChainedEvents)) {
				continue
			}
			require.NoError(t, os.Remove(filepath.Join(older, n.Name())))
		}
		e.restoreSnapshot("s")

		require.Equal(t, auditverify.VerdictValid, e.verifyDirs(fixedCheckpointKey, older).Verdict, "test premise: the older directory alone is at the snapshot")
		r := e.verifyDirs(fixedCheckpointKey, older, newer)
		require.Equal(t, auditverify.VerdictBroken, r.Verdict, "%s", r.Reason)
	})
}

// A directory whose only anchor is signed under another checkpoint key (an
// earlier key epoch) proves nothing about this trail: INDETERMINATE, never
// VALID, and the file is named. An empty directory is no evidence either.
func TestAnchorDir_OnlyForeignEpoch_Indeterminate(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.rollbackChain()
		b := *e.anchorBundle()
		b.KeyVersion = "v0"
		b.Signature = auditverify.SignCheckpoint(&auditverify.Checkpoint{ChainedEvents: b.ChainedEvents, HeadID: b.HeadID, HeadHash: b.HeadHash, KeyVersion: b.KeyVersion},
			[]byte(strings.Repeat("k", 32)))
		dir := t.TempDir()
		path, err := auditverify.PublishAnchorFile(dir, &b)
		require.NoError(t, err)

		r := e.verifyDirs(fixedCheckpointKey, dir)
		require.Equal(t, auditverify.VerdictIndeterminate, r.Verdict, "%s", r.Reason)
		require.Contains(t, strings.Join(r.AnchorDirNotes, "\n"), path)

		r = e.verifyDirs(fixedCheckpointKey, t.TempDir())
		require.Equal(t, auditverify.VerdictIndeterminate, r.Verdict, "an empty anchor directory is no evidence: %s", r.Reason)
	})
}
