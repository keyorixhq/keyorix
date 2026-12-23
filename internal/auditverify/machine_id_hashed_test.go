// machine_id_hashed_test.go — AUDIT-HASH-V3-1: the independent verifier, like
// the server, reads a changed or removed machine_identity_id on a newly
// appended row as BROKEN. Uses only what predates hash version 3, so it also
// runs against the pre-change commit (red proof).
package auditverify_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestDifferential_MachineIdentityIDIsHashed(t *testing.T) {
	for _, edit := range []string{
		"UPDATE audit_events SET machine_identity_id = 42 WHERE id = 2",
		"UPDATE audit_events SET machine_identity_id = NULL WHERE id = 2",
	} {
		f := newDiffFixture(t)
		f.logEvents(1, time.Hour)
		mid := uint(9)
		require.NoError(t, f.local.LogAuditEvent(f.ctx, &models.AuditEvent{EventType: "secret.read", Description: "machine",
			EventTime: time.Now().UTC().Add(-time.Minute).Truncate(time.Second), ActorType: "machine", MachineIdentityID: &mid}))
		f.logEvents(1, 0)
		f.exec(edit)

		want := f.oracle()
		got, err := auditverify.Verify(f.ctx, f.openIndependent(), auditverify.Options{})
		require.NoError(t, err)
		require.False(t, want.Valid, "%s: server", edit)
		require.Equal(t, auditverify.VerdictBroken, got.Verdict, "%s: %s", edit, got.Reason)
		require.NotNil(t, got.FirstBrokenID)
		assert.Equal(t, uint64(2), *got.FirstBrokenID)
	}
}
