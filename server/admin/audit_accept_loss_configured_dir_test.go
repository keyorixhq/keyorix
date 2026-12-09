package admin

// ADR-129 §5.1 and §5.2 (finding 129-C1): `admin audit accept-loss` reads
// the configured audit.anchor_publication.dir whether or not --anchor-dir is
// given. SQLite and PostgreSQL (KEYORIX_TEST_PG_DSN), the harness of
// audit_accept_loss_anchor_dir_test.go.

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
)

// The drill's step 6 shape with the anchor in the configured directory and
// no --anchor-dir: the plan refuses until the anchor's missing head is
// named, naming the file. Red on main: the gap is sealed and the cut tail
// goes unmeasured.
func TestAcceptLoss_ConfiguredAnchorDir_IsTheWitnessWithoutFlag(t *testing.T) {
	alDirRun(t, func(t *testing.T, e *alDirEnv) {
		dir := t.TempDir()
		anchor, cp := alRollback(t, e, dir)
		e.cfg.Audit.AnchorPublication.Dir = dir
		acceptLossFlags(5)
		acceptLossConfirm = true

		_, err := runAL(t, e)
		require.ErrorIs(t, err, core.ErrAuditLossRefused, "the configured directory's anchor certifies a head that is gone and not named")
		assert.Contains(t, err.Error(), anchor)
		assert.Contains(t, err.Error(), fmt.Sprintf("--first-broken-id %d", cp.HeadID))
		assert.Equal(t, 0, sealCount(t, e), "nothing written")

		acceptLossBrokenIDs = []uint{5, cp.HeadID}
		out, err := runAL(t, e)
		require.NoError(t, err, "output:\n%s", out)
		assert.Contains(t, out, "anchors read from: "+dir)
		assert.Contains(t, out, fmt.Sprintf("certified before the loss: 13 events through #13 (anchor file %s)", anchor))
		assert.Contains(t, out, "Published the new checkpoint to "+dir)
		assert.Equal(t, 1, sealCount(t, e))
	})
}

// An --anchor-dir does not replace the configured directory.
func TestAcceptLoss_ConfiguredAnchorDir_FlagDoesNotReplaceIt(t *testing.T) {
	alDirRun(t, func(t *testing.T, e *alDirEnv) {
		dir := t.TempDir()
		anchor, _ := alRollback(t, e, dir)
		e.cfg.Audit.AnchorPublication.Dir = dir
		acceptLossFlags(5)
		setAnchorDirs(t, t.TempDir())
		acceptLossConfirm = true

		_, err := runAL(t, e)
		require.ErrorIs(t, err, core.ErrAuditLossRefused)
		assert.Contains(t, err.Error(), anchor)
		assert.Equal(t, 0, sealCount(t, e))
	})
}

// Directory not configured and no flag: unchanged, the gap is sealed and
// no directory is read.
func TestAcceptLoss_NoAnchorDirConfigured_Unchanged(t *testing.T) {
	alDirRun(t, func(t *testing.T, e *alDirEnv) {
		alGapOnly(t, e)
		acceptLossFlags(5)
		acceptLossConfirm = true
		out, err := runAL(t, e)
		require.NoError(t, err, "output:\n%s", out)
		assert.NotContains(t, out, "anchors read from")
		assert.Equal(t, 1, sealCount(t, e))
	})
}

// Fail-closed cases (ADR-129 §5.6): a configured directory that is missing,
// an --anchor-dir given as an empty string, and a configured directory that
// holds no anchor while the trail carries the publication marker. Nothing
// is written. An empty configured directory for a trail without the marker
// is not evidence: the plan proceeds.
func TestAcceptLoss_ConfiguredAnchorDir_FailClosed(t *testing.T) {
	t.Run("configured directory missing", func(t *testing.T) {
		alDirRun(t, func(t *testing.T, e *alDirEnv) {
			alGapOnly(t, e)
			acceptLossFlags(5)
			acceptLossConfirm = true
			missing := filepath.Join(t.TempDir(), "not-mounted")
			e.cfg.Audit.AnchorPublication.Dir = missing
			_, err := runAL(t, e)
			require.Error(t, err)
			assert.Contains(t, err.Error(), missing)
			assert.Contains(t, err.Error(), config.AuditAnchorPublicationSettingName)
			assert.Equal(t, 0, sealCount(t, e))
		})
	})
	t.Run("empty --anchor-dir", func(t *testing.T) {
		alDirRun(t, func(t *testing.T, e *alDirEnv) {
			alGapOnly(t, e)
			acceptLossFlags(5)
			acceptLossConfirm = true
			setAnchorDirs(t, "")
			_, err := runAL(t, e)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "--anchor-dir was given an empty path")
			assert.Equal(t, 0, sealCount(t, e))
		})
	})
	t.Run("configured directory empty, trail carries the publication marker", func(t *testing.T) {
		alDirRun(t, func(t *testing.T, e *alDirEnv) {
			st := e.open()
			alLogEvents(t, st, 10)
			c := alCore(st)
			_, _, err := c.WriteAuditCheckpoint(context.Background())
			require.NoError(t, err)
			c.SetAuditAnchorPublisher(auditanchor.New(t.TempDir()))
			require.NoError(t, c.StartAuditAnchorPublication(context.Background()))
			require.NoError(t, e.db.Exec("DELETE FROM audit_events WHERE id = 4").Error)
			acceptLossFlags(5)
			acceptLossConfirm = true
			empty := t.TempDir()
			e.cfg.Audit.AnchorPublication.Dir = empty
			_, err = runAL(t, e)
			require.Error(t, err)
			assert.Contains(t, err.Error(), empty+" ("+config.AuditAnchorPublicationSettingName+") holds no anchor")
			assert.Contains(t, err.Error(), "system.audit_anchor_publication_enabled")
			assert.Equal(t, 0, sealCount(t, e))
		})
	})
	t.Run("configured directory empty, no publication marker: proceeds", func(t *testing.T) {
		alDirRun(t, func(t *testing.T, e *alDirEnv) {
			alGapOnly(t, e)
			acceptLossFlags(5)
			acceptLossConfirm = true
			empty := t.TempDir()
			e.cfg.Audit.AnchorPublication.Dir = empty
			out, err := runAL(t, e)
			require.NoError(t, err, "output:\n%s", out)
			assert.Contains(t, out, "anchors read from: "+empty)
			assert.Equal(t, 1, sealCount(t, e))
		})
	})
}
