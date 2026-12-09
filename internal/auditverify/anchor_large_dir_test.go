package auditverify_test

// ANCHOR-TAILS-L6 review (MEDIUM-1): the server never prunes the anchor
// directory, so it only grows, and a full read of a large directory on a
// slow mount can take longer than the per-operation bound while every file
// still answers. The bound applies to a read that stops making progress (a
// hung mount), not to one that is merely long; a whole read that keeps
// making progress has a ceiling of 30 bounds.

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core"
)

// largeDirFiles is how many entries the large directory holds: enough that
// reading it takes many times longer than reading any one of them.
const largeDirFiles = 6000

// A real directory, read by the server's own reader, with the bound lowered
// to a quarter of what reading the directory takes: the full verification
// reads it as it does with the default bound, never "cannot be read".
func TestAnchorRead_LargeDirectoryPastBound_FullVerificationReadsIt(t *testing.T) {
	// Not parallel: a full verification takes the cross-replica advisory
	// lock (see rollback_anchor_dir_test.go).
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		dir := t.TempDir()
		e.core.SetAuditAnchorPublisher(auditanchor.New(dir))
		e.log(10, 0)
		_, _, err := e.core.WriteAuditCheckpoint(e.ctx)
		require.NoError(t, err)
		// Entries that are not anchors are listed, opened, hashed and parsed
		// like anchors and authenticate nothing: the outcome below depends
		// only on whether the read finishes.
		for i := range largeDirFiles {
			require.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("filler-%05d.json", i)), []byte("{}"), 0o600))
		}
		base := e.fullVerification(e.core)
		require.NotContains(t, base.NotProvenReason, "cannot be read", "test premise: the directory reads with the default bound")

		start := time.Now()
		_, err = auditverify.ReadAnchorDir(dir)
		require.NoError(t, err)
		bound := max(time.Since(start)/4, 25*time.Millisecond)
		start = time.Now()
		_, err = auditverify.ReadAnchorDir(dir)
		require.NoError(t, err)
		require.Greater(t, time.Since(start), bound, "test premise: one read of the directory takes longer than the bound")

		e.core.SetAuditAnchorIOTimeout(bound)
		rep := returnsWithin(t, "the full verification", func() *core.AuditVerifyReport { return e.fullVerification(e.core) })
		require.Equal(t, base.Status, rep.Status, "%s", rep.Reason)
		require.Equal(t, base.NotProvenReason, rep.NotProvenReason)
	})
}
