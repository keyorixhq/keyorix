package core

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Rows without a primary key (a store or double that leaves ID unset) are matched on
// their remaining fields: returned by both queries they count once, and two distinct
// rows that differ only in time still count twice.
func TestIdentityOf_RowsWithoutID(t *testing.T) {
	at := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	a := accessLog(1, "alice", "10.0.0.1", at)
	require.Equal(t, identityOf(a), identityOf(a))
	require.NotEqual(t, identityOf(a), identityOf(accessLog(1, "alice", "10.0.0.1", at.Add(time.Microsecond))))
	withID, otherID := a, a
	withID.ID, otherID.ID = 7, 8
	require.NotEqual(t, identityOf(withID), identityOf(otherID), "distinct stored rows with identical fields stay distinct")
}
