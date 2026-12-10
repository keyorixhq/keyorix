package auditverify_test

// FIX-AUDIT-VERIFY-1 item 2, on each backend (the two drivers return a NULL
// differently): before the fix the scan of a NULL stopped the run (exit 3).

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
)

// A NULL in a text column of a chained row is a direct database write (the
// server never writes NULL there): BROKEN naming the row, not a run error.
func TestNullTextColumn_ChainedRowIsBroken(t *testing.T) {
	t.Parallel()
	for _, col := range []string{"ip_address", "description", "diff", "actor_type"} {
		t.Run(col, func(t *testing.T) {
			t.Parallel()
			onEachBackend(t, func(t *testing.T, e *truncEnv) {
				e.plainChain()
				e.exec("UPDATE audit_events SET " + col + " = NULL WHERE id = 7")
				for _, key := range [][]byte{fixedCheckpointKey, nil} {
					r := e.verify(key, nil)
					require.Equal(t, auditverify.VerdictBroken, r.Verdict, "reason: %s", r.Reason)
					require.Equal(t, 1, r.ExitCode())
					require.NotNil(t, r.FirstBrokenID)
					require.Equal(t, uint64(7), *r.FirstBrokenID)
					require.Contains(t, r.Reason, "event #7 holds NULL in "+col)
				}
			})
		})
	}
}
