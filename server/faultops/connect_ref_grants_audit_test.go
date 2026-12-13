package faultops

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// CORE-ERRORS-TAILS-1 item 3 (#5335): what a refused audit row does to the ref-grant
// routes, over both transports (see ops_connect_ref_grants_test.go for the rule).
//
// Each case arms the first audit append and checks the documented answer (REST 503,
// gRPC Unavailable) AND that nothing was left behind: no grant created, and the
// connector's last grant still there when its delete was refused. The generic
// fail-closed sweep (TestAuditTx3Mutation_AuditFailureFailsClosedChangesNothing)
// already covers the creates; the last-grant delete is a second scenario of the delete
// key, which the catalog holds only as its revocation, so it is driven here.
func TestRefGrantRoutes_RefusedAuditRowAnswersUnavailableAndLeavesNoHalfState(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name   string
		op     operation
		answer string // prefix of opResult.Detail
		grants int    // grants the connector holds after the refused call
	}{
		{"REST create", operation{Key: restCreateRefGrantKey, Setup: refGrantSetup(0), Execute: restCreateRefGrantExec}, "HTTP 503", 0},
		{"gRPC create", operation{Key: grpcCreateRefGrantKey, Setup: refGrantSetup(0), Execute: grpcCreateRefGrantExec}, "Unavailable", 0},
		{"REST delete of the last grant", refGrantLastDeleteOp(restDeleteRefGrantKey, restDeleteRefGrantExec), "HTTP 503", 1},
		{"gRPC delete of the last grant", refGrantLastDeleteOp(grpcDeleteRefGrantKey, grpcDeleteRefGrantExec), "Unavailable", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newFaultWorld(t, nil)
			state, err := tc.op.Setup(ctx, w)
			require.NoError(t, err, "setup")
			drainAllBackgroundGoroutines()
			before, err := snapshotDB(w.db)
			require.NoError(t, err)

			w.faulty.Arm(&faultstorage.FaultSpec{
				Method: "LogAuditEvent", NthCall: 1, Kind: faultstorage.KindError, Err: errFuzzInjected,
			})
			result, execErr := tc.op.Execute(ctx, w, state)
			fired := w.faulty.Fired()
			w.faulty.Arm(nil)
			drainAllBackgroundGoroutines()

			require.True(t, fired, "the op never appended an audit row through storage: the premise of this test is gone")
			require.NoError(t, execErr, "transport error")
			require.False(t, result.Success, "reported success although its audit row could not be written: %s", result.Detail)
			require.True(t, strings.HasPrefix(result.Detail, tc.answer), "want the documented %q answer, got %s", tc.answer, result.Detail)

			var grants int64
			require.NoError(t, w.db.Model(&models.ConnectRefGrant{}).Count(&grants).Error)
			require.EqualValues(t, tc.grants, grants, "grant rows after the refused call")
			after, err := snapshotDB(w.db)
			require.NoError(t, err)
			require.Empty(t, diffTables(before, after), "the refused call changed state anyway")
		})
	}
}
