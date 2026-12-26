// audit_verify_state_pasthead_test.go pins the "state claims rows past the
// chain head" guard in loadAuditVerifyState (audit_verify_state.go, the
// claimedThrough() > ev.head branch).
//
// The input: a full verification certified rows past the latest checkpoint, so
// the signed state claims through #N while the checkpoint pin stays at an older
// head. The rows above the pin are then deleted. The pin is intact and the
// chain from genesis to the surviving head is internally consistent, so nothing
// but the state's own claim shows that rows vanished. Without the guard the
// trail reads valid.
//
// Every case runs on SQLite and, with KEYORIX_TEST_PG_DSN, on PostgreSQL.
package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuditVerifyState_ClaimedPastHead_PinIntact_RowsDeleted_ReadsBroken(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		ctx := context.Background()
		fcCertify(t, e)
		pin := latestHeadID(t, e.c)
		e.clk.advance()
		logIncrEvents(t, e.c, e.clk, 5)
		// The full job moves LastFull/AuditHead past the pin; the checkpoint
		// pin does not move.
		j := waitAuditJob(t, e.c, startFullJobWhenFree(t, e.c))
		require.Equal(t, AuditVerifyJobSucceeded, j.State)
		st, _, err := e.c.loadAuditVerifyStateUnobserved(ctx)
		require.NoError(t, err)
		require.Greater(t, st.claimedThrough(), pin, "precondition: the state certified rows past the pin")
		require.Equal(t, pin, latestHeadID(t, e.c), "precondition: the checkpoint pin did not move")

		require.NoError(t, e.db.Exec("DELETE FROM audit_events WHERE id > ?", pin).Error)

		c := e.restart()
		p, err := c.AuditVerificationStatus(ctx)
		require.NoError(t, err)
		assert.Equal(t, AuditVerifyStatusBroken, p.Status, "posture must not read valid when certified rows are gone")
		inc, err := c.VerifyAuditChainIncremental(ctx)
		require.NoError(t, err)
		assert.Equal(t, AuditVerifyStatusBroken, inc.Status, "incremental verification must not read valid when certified rows are gone")
	})
}
