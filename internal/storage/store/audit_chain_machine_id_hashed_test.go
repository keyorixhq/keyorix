// audit_chain_machine_id_hashed_test.go — AUDIT-HASH-V3-1: a newly appended
// row's machine_identity_id is inside the hash chain (hash version 3), so
// changing or removing it is caught. Before version 3 it was outside the chain
// and both edits verified. Uses only fields that predate version 3, so it also
// runs against the pre-change commit (red proof).
package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestAuditChain_MachineIdentityIDIsHashed(t *testing.T) {
	for _, edit := range []string{
		"UPDATE audit_events SET machine_identity_id = 42 WHERE id = ?",
		"UPDATE audit_events SET machine_identity_id = NULL WHERE id = ?",
	} {
		ls := newAuditChainTestStore(t)
		base := time.Now().UTC()
		mid, tr := uint(9), true
		appendEvent(t, ls, "secret.read", "first", base)
		second := &models.AuditEvent{EventType: "secret.read", Description: "second", Success: &tr,
			EventTime: base.Add(time.Second), ActorType: "machine", MachineIdentityID: &mid}
		require.NoError(t, ls.LogAuditEvent(context.Background(), second))
		appendEvent(t, ls, "secret.read", "third", base.Add(2*time.Second))

		v, err := ls.VerifyAuditChain(context.Background(), nil)
		require.NoError(t, err)
		require.True(t, v.Valid, v.Reason)

		require.NoError(t, ls.db.Exec(edit, second.ID).Error)
		v, err = ls.VerifyAuditChain(context.Background(), nil)
		require.NoError(t, err)
		require.False(t, v.Valid, "%s: a changed machine identity must break the chain", edit)
		require.NotNil(t, v.FirstBrokenID)
		assert.Equal(t, second.ID, *v.FirstBrokenID)
	}
}
