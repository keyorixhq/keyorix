package admin

// RESTORE-OFFLINE-B4-1 item 2 (deep review L3 of #6278): the
// untrusted-seal-record exception to the offline B4 refusal. While the seal
// record fails its signature no anchor can authenticate, so the server reads
// a directory without its own anchor not_proven and reports the seal problem.
// The offline commands keep the seal's own refusal in front: restore's check
// before install, accept-loss's plan.
//
// Not t.Parallel(): package-level cobra flag vars and chdir.

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/core"
)

// The untrusted-seal-record exception (deep review L3): the server reads a
// directory without its own anchor not_proven while the seal record fails its
// signature, because no anchor can authenticate then. The restore does not
// put the B4 refusal in front of the seal's own: the check before install
// refuses with the seal's reason and nothing is loaded.
func TestAdminRestore_ConfiguredAnchorDir_NoOwnAnchor_UntrustedSealRecord_SealReasonWins(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		ctx := context.Background()
		e.c.SetAuditAnchorPublisher(auditanchor.New(t.TempDir()))
		require.NoError(t, e.c.StartAuditAnchorPublication(ctx))
		e.sealLoss(t)
		val, found, err := e.st.GetSystemMetadata(ctx, auditSealsMetadataKey)
		require.NoError(t, err)
		require.True(t, found, "precondition: the source holds one seal record")
		parts := strings.Split(val, "\x1f")
		require.Len(t, parts, 4, "precondition: one aseal-v1 line")
		parts[3] = strings.Repeat("0", 64)
		require.NoError(t, e.st.SetSystemMetadata(ctx, auditSealsMetadataKey, strings.Join(parts, "\x1f")))
		archive := e.backup(t)

		dir := t.TempDir()
		writeNotAnAnchor(t, dir, "junk.json")
		configureAnchorDir(t, e.dstCfgPath, dir)
		_, err = e.restore(t, archive)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "fails its signature under the supplied checkpoint key")
		assert.NotContains(t, err.Error(), "none of the 1 files in the anchor directory")
		e.requireNoRowsLoaded(t)
	})
}

// The untrusted-seal-record exception: the plan refuses a seal record that
// fails its signature with that reason; the B4 refusal is not put in front.
func TestAcceptLoss_ConfiguredAnchorDir_NoOwnAnchor_UntrustedSealRecord_SealReasonWins(t *testing.T) {
	alDirRun(t, func(t *testing.T, e *alDirEnv) {
		st := alPublishedGap(t, e)
		acceptLossFlags(5)
		acceptLossConfirm = true
		out, err := runAL(t, e)
		require.NoError(t, err, "precondition: the first acceptance; output:\n%s", out)
		ctx := context.Background()
		val, found, err := st.GetSystemMetadata(ctx, auditSealsMetadataKey)
		require.NoError(t, err)
		require.True(t, found)
		parts := strings.Split(val, "\x1f")
		require.Len(t, parts, 4, "precondition: one aseal-v1 line")
		parts[3] = strings.Repeat("0", 64)
		require.NoError(t, st.SetSystemMetadata(ctx, auditSealsMetadataKey, strings.Join(parts, "\x1f")))
		require.NoError(t, e.db.Exec("DELETE FROM audit_events WHERE id = 8").Error)

		dir := t.TempDir()
		writeNotAnAnchor(t, dir, "junk.json")
		e.cfg.Audit.AnchorPublication.Dir = dir
		acceptLossFlags(9)
		_, err = runAL(t, e)
		require.ErrorIs(t, err, core.ErrAuditLossRefused)
		assert.Contains(t, err.Error(), "the audit seal record cannot be trusted")
		assert.NotContains(t, err.Error(), "none of the 1 files in the anchor directory")
		assert.Equal(t, 1, sealCount(t, e))
	})
}
