package admin

// RESTORE-OFFLINE-B4-1 (deep review L2 of #6278): ADR-127 B4 for `admin audit
// accept-loss`. Once anchor publication has been on, a configured directory
// that holds files but none signed under this database's checkpoint key reads
// BROKEN at a server start. Accepting a loss there would publish a fresh
// anchor into it and turn the replaced directory into a valid one, so the
// command refuses before anything is written. The server's exceptions stay
// exceptions: an untrusted seal record (the plan refuses it with its own
// reason) and the window after a key change before the first anchor under
// the new key.
//
// Not t.Parallel(): package-level cobra flag vars (accept-loss flags).

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	storelib "github.com/keyorixhq/keyorix/internal/storage/store"
)

// alPublishedGap is a 10-event trail with a checkpoint, publication turned on
// (the marker is in the trail, its anchor in a directory the test does not
// use), and row 4 deleted.
func alPublishedGap(t *testing.T, e *alDirEnv) *storelib.LocalStorage {
	t.Helper()
	st := e.open()
	alLogEvents(t, st, 10)
	c := alCore(st)
	_, _, err := c.WriteAuditCheckpoint(context.Background())
	require.NoError(t, err)
	c.SetAuditAnchorPublisher(auditanchor.New(t.TempDir()))
	require.NoError(t, c.StartAuditAnchorPublication(context.Background()))
	require.NoError(t, e.db.Exec("DELETE FROM audit_events WHERE id = 4").Error)
	return st
}

func anchorDirFileCount(t *testing.T, dir string) int {
	t.Helper()
	ents, err := os.ReadDir(dir)
	require.NoError(t, err)
	return len(ents)
}

// The finding: the configured directory holds only a file under another key,
// or only a file that is not an anchor. Refused before the confirm step,
// naming the directory and the evidence step; no seal, nothing published into
// the directory. Red on main: the loss was accepted and a fresh anchor
// published beside the planted file.
func TestAcceptLoss_ConfiguredAnchorDir_NoOwnAnchor_Refused(t *testing.T) {
	for _, tc := range []struct {
		name  string
		plant func(t *testing.T, dir string)
	}{
		{"only an anchor under another key version", func(t *testing.T, dir string) {
			writeBundle(t, dir, "foreign.json", foreignEpochBundle(2))
		}},
		{"only a file that is not an anchor", func(t *testing.T, dir string) {
			writeNotAnAnchor(t, dir, "junk.json")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			alDirRun(t, func(t *testing.T, e *alDirEnv) {
				alPublishedGap(t, e)
				dir := t.TempDir()
				tc.plant(t, dir)
				e.cfg.Audit.AnchorPublication.Dir = dir
				acceptLossFlags(5)
				acceptLossConfirm = true

				out, err := runAL(t, e)
				require.ErrorIs(t, err, core.ErrAuditLossRefused, "output:\n%s", out)
				assert.Contains(t, err.Error(), "none of the 1 files in the anchor directory "+dir+" ("+config.AuditAnchorPublicationSettingName+")")
				assert.Contains(t, err.Error(), "is signed under this database's checkpoint key")
				assert.Contains(t, err.Error(), "move these files out of the anchor directory and keep them as evidence")
				assert.Equal(t, 0, sealCount(t, e))
				assert.Equal(t, 1, anchorDirFileCount(t, dir), "nothing was published into the directory")
			})
		})
	}
}

// What B4 does not refuse here: no publication marker, and this database's
// anchor beside a planted file.
func TestAcceptLoss_ConfiguredAnchorDir_NoOwnAnchor_Unchanged(t *testing.T) {
	t.Run("no publication marker", func(t *testing.T) {
		alDirRun(t, func(t *testing.T, e *alDirEnv) {
			alGapOnly(t, e)
			dir := t.TempDir()
			writeNotAnAnchor(t, dir, "junk.json")
			e.cfg.Audit.AnchorPublication.Dir = dir
			acceptLossFlags(5)
			acceptLossConfirm = true
			out, err := runAL(t, e)
			require.NoError(t, err, "output:\n%s", out)
			assert.Equal(t, 1, sealCount(t, e))
		})
	})
	t.Run("own anchor beside a foreign-key anchor", func(t *testing.T) {
		alDirRun(t, func(t *testing.T, e *alDirEnv) {
			st := alPublishedGap(t, e)
			dir := t.TempDir()
			writeAnchor(t, st, dir, "own.json")
			writeBundle(t, dir, "foreign.json", foreignEpochBundle(2))
			e.cfg.Audit.AnchorPublication.Dir = dir
			acceptLossFlags(5)
			acceptLossConfirm = true
			out, err := runAL(t, e)
			require.NoError(t, err, "output:\n%s", out)
			assert.Equal(t, 1, sealCount(t, e))
		})
	})
}

var alKey2 = bytes.Repeat([]byte{0x42}, 32)

// alKeyChanged publishes an anchor under "v1" into dir (with the marker),
// moves the checkpoint key to alKey2/"v2" with a completed key transition and
// deletes row 4. With republish, a server start on "v2" over a copy of dir
// publishes there and records the first anchor under the new key; dir itself
// keeps only the "v1" anchor.
func alKeyChanged(t *testing.T, e *alDirEnv, republish bool) (dir string) {
	t.Helper()
	ctx := context.Background()
	st := e.open()
	alLogEvents(t, st, 10)
	c1 := alCore(st)
	_, _, err := c1.WriteAuditCheckpoint(ctx)
	require.NoError(t, err)
	dir = t.TempDir()
	c1.SetAuditAnchorPublisher(auditanchor.New(dir))
	require.NoError(t, c1.StartAuditAnchorPublication(ctx))
	require.Equal(t, 1, anchorDirFileCount(t, dir), "precondition: one anchor under v1")
	require.NoError(t, c1.PrepareAuditKeyTransition(ctx, alKey2, "v2"))
	c2 := core.NewKeyorixCore(st)
	c2.SetAuditCheckpointKey(alKey2, "v2")
	done, err := c2.CompleteAuditKeyTransition(ctx)
	require.NoError(t, err)
	require.True(t, done, "precondition: the key transition completed")
	if republish {
		c3 := core.NewKeyorixCore(st)
		c3.SetAuditCheckpointKey(alKey2, "v2")
		c3.SetAuditIncrementalVerification(time.Minute, 4)
		c3.SeedAuditWatermark(ctx)
		copyDir := t.TempDir()
		ents, err := os.ReadDir(dir)
		require.NoError(t, err)
		data, err := os.ReadFile(filepath.Join(dir, ents[0].Name()))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(copyDir, ents[0].Name()), data, 0o600))
		c3.SetAuditAnchorPublisher(auditanchor.New(copyDir))
		require.NoError(t, c3.StartAuditAnchorPublication(ctx))
		_, found, err := st.GetSystemMetadata(ctx, "audit_anchor_republished")
		require.NoError(t, err)
		require.True(t, found, "precondition: the first anchor under v2 is recorded")
	}
	require.NoError(t, e.db.Exec("DELETE FROM audit_events WHERE id = 4").Error)
	return dir
}

func runALv2(t *testing.T, e *alDirEnv) (string, error) {
	t.Helper()
	req, err := acceptLossRequest()
	require.NoError(t, err)
	return captureStdout(t, func() error {
		return acceptLoss(context.Background(), e.cfg, e.open(), alKey2, "v2", req)
	})
}

// The replaced-key window: after a key change and before the first anchor
// under the new key, a directory holding only the anchor under the replaced
// key is not refused (the server reads it not_proven and re-publishes). Once
// the first anchor under the new key is recorded, the window is closed and
// the same directory is refused.
func TestAcceptLoss_ConfiguredAnchorDir_NoOwnAnchor_ReplacedKeyWindow(t *testing.T) {
	t.Run("window open: proceeds", func(t *testing.T) {
		alDirRun(t, func(t *testing.T, e *alDirEnv) {
			e.cfg.Audit.AnchorPublication.Dir = alKeyChanged(t, e, false)
			acceptLossFlags(5)
			acceptLossConfirm = true
			out, err := runALv2(t, e)
			require.NoError(t, err, "output:\n%s", out)
			assert.Equal(t, 1, sealCount(t, e))
		})
	})
	t.Run("window closed: refused", func(t *testing.T) {
		alDirRun(t, func(t *testing.T, e *alDirEnv) {
			dir := alKeyChanged(t, e, true)
			e.cfg.Audit.AnchorPublication.Dir = dir
			acceptLossFlags(5)
			acceptLossConfirm = true
			_, err := runALv2(t, e)
			require.ErrorIs(t, err, core.ErrAuditLossRefused)
			assert.Contains(t, err.Error(), "none of the 1 files in the anchor directory "+dir)
			assert.Equal(t, 0, sealCount(t, e))
		})
	})
}
