package core

// Characterisation tests from the FABLE-INFOSEC-AUDIT-1 review (claim 34, B9).
// They pin what the code does today in two corners no ADR decides, so a
// change to either is noticed and decided rather than slipping in.

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
)

// Claim 34: a retention purge run without a checkpoint key (encryption off)
// writes no anchor, so nothing records that the rows it removed were broken.
// Until a keyed purge runs, the verifier reads the purge of a modified row and
// the purge of a sound one the same way: not valid, a link break at the first
// survivor. The removed break is indistinguishable, but never laundered to valid.
func TestAuditRetention_UnkeyedPurge_BrokenAndSoundReadAlike(t *testing.T) {
	ctx := context.Background()
	verdictAfterUnkeyedPurge := func(t *testing.T, tamper bool) storage.AuditChainVerification {
		c, db, fixed := newReanchorTestCore(t)
		c.SetAuditCheckpointKey(nil, "")
		var oldest []uint
		for i := range 5 {
			ev := logChainedEvent(t, c, "secret.read", fixed.AddDate(0, 0, -90).Add(time.Duration(i)*time.Second))
			oldest = append(oldest, ev.ID)
		}
		for i := range 3 {
			logChainedEvent(t, c, "secret.read", fixed.Add(-time.Hour+time.Duration(i)*time.Second))
		}
		if tamper {
			require.NoError(t, db.Exec("UPDATE audit_events SET description = 'modified after the fact' WHERE id = ?", oldest[2]).Error)
			v, err := c.VerifyAuditChain(ctx)
			require.NoError(t, err)
			require.False(t, v.Valid, "precondition: the modified row breaks the chain")
		}
		_, err := c.PurgeAuditLogs(ctx, AuditLogRetentionConfig{RetentionDays: 60})
		require.NoError(t, err)
		_, ok, err := c.storage.GetSystemMetadata(ctx, auditRetentionAnchorKey)
		require.NoError(t, err)
		require.False(t, ok, "precondition: the unkeyed purge wrote no anchor")
		v, err := c.VerifyAuditChain(ctx)
		require.NoError(t, err)
		return *v
	}
	broken := verdictAfterUnkeyedPurge(t, true)
	sound := verdictAfterUnkeyedPurge(t, false)
	assert.False(t, broken.Valid, "a purged modified row is never read valid")
	assert.False(t, sound.Valid, "characterisation: an unkeyed purge of sound rows also reads not valid")
	assert.Contains(t, broken.Reason, "prev_hash does not link")
	assert.Equal(t, sound.Reason, broken.Reason, "characterisation: nothing tells the purged break from an honest unkeyed purge")
}

// B9: the host witness file is compared by counts and head, never by
// signature, and a missing witness is replaced. A host attacker who puts an
// older copy of the SQLite file back AND deletes the witness leaves nothing
// on the box that sees the rollback: the witness is rewritten at the copy's
// lower mark and the status reads valid.
func TestAuditWitness_DeletedWitnessWithFileCopyRollback_NotSeenOnBox(t *testing.T) {
	t.Parallel()
	h := newWitnessHost(t)
	copyPath, before := certifyAndCopy(t, h)
	require.Equal(t, int64(14), witnessCount(t, h.w))
	require.NoError(t, os.Remove(h.w))
	h.rollBack(t, copyPath, true)
	require.NoError(t, h.tick(t, "secret.read", 1))

	assert.NotEqual(t, before, readWitnessFile(t, h.w), "the witness was rewritten")
	assert.Equal(t, int64(12), witnessCount(t, h.w), "characterisation: the witness now certifies the copy's 11 events plus one, below the 14 it held")
	st, _, err := h.c.loadAuditVerifyStateUnobserved(context.Background())
	require.NoError(t, err)
	assert.Nil(t, st.Failure, "characterisation: no verification failure is recorded")
	assert.Equal(t, AuditVerifyStatusValid, incrVerify(t, h.c).Status, "characterisation: the rolled-back trail reads valid on the box")
}
