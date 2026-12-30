package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// The re-publication record closes the replaced-key window (M1 of
// REVIEW-6278-DEEP-1) only when it authenticates under the current key for
// the active transition: the row alone (its event purged), the event alone
// (its row deleted), never a row MACed under another key or for an earlier
// transition. The end-to-end cases are in internal/auditverify
// (TestAnchorRead_AfterKeyChange_WindowClosed_*).
func TestAuditAnchorRepublished_RecordBinding(t *testing.T) {
	ctx := context.Background()
	fcRun(t, func(t *testing.T, e *fcEnv) {
		fcCertify(t, e)
		c := aktRotate(t, e)
		tr, err := c.activeAuditKeyTransition(ctx)
		require.NoError(t, err)
		require.NotNil(t, tr, "test premise: the transition to v2 is active")
		done, err := c.auditAnchorRepublished(ctx, tr)
		require.NoError(t, err)
		require.False(t, done, "no anchor under v2 yet: the window is open")

		// A row MACed under the old key does not authenticate.
		require.NoError(t, c.storage.SetSystemMetadata(ctx, auditAnchorRepublishedKey, e.c.encodeAuditAnchorRepublished(tr)))
		done, err = c.auditAnchorRepublished(ctx, tr)
		require.NoError(t, err)
		require.False(t, done, "a row signed under another key is not the record")

		// The row alone closes the window (the event may have been purged).
		require.NoError(t, c.storage.SetSystemMetadata(ctx, auditAnchorRepublishedKey, c.encodeAuditAnchorRepublished(tr)))
		done, err = c.auditAnchorRepublished(ctx, tr)
		require.NoError(t, err)
		require.True(t, done, "the authentic row closes the window")

		// The event alone closes it too (the row may have been deleted).
		require.NoError(t, c.storage.SetSystemMetadata(ctx, auditAnchorRepublishedKey, "garbage"))
		require.True(t, c.writeAuditEventFull(ctx, auditAnchorRepublishedEvent, nil, nil, nil, "", auditAnchorRepublishedDescription(tr)))
		done, err = c.auditAnchorRepublished(ctx, tr)
		require.NoError(t, err)
		require.True(t, done, "the in-chain event closes the window")

		// Neither carries over to the next transition.
		require.NoError(t, c.storage.SetSystemMetadata(ctx, auditAnchorRepublishedKey, c.encodeAuditAnchorRepublished(tr)))
		require.NoError(t, c.PrepareAuditKeyTransition(ctx, aktKey3, "v3"))
		c3 := aktOnKey(t, e, aktKey3, "v3", true)
		tr3, err := c3.activeAuditKeyTransition(ctx)
		require.NoError(t, err)
		require.NotNil(t, tr3, "test premise: the transition to v3 is active")
		done, err = c3.auditAnchorRepublished(ctx, tr3)
		require.NoError(t, err)
		require.False(t, done, "the record of transition #1 does not close the window of transition #2")
	})
}
