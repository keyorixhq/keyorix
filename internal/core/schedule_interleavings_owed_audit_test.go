package core

// schedule_interleavings_owed_audit_test.go: the schedule harness's audit-count
// oracle (ORACLE 3) must hold when an audit append is slow or fails and the
// event is queued as owed (audit_owed.go) instead of landing in the chain at
// once. TestScheduleInterleavings_Postgres failed that way under load (run
// 49194781097): the 5s owedAuditWait expired, the event was correctly queued,
// and the chain-only count read 3 of 4. This test makes the append fail
// deterministically.

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

func TestScheduleOracle3_CountsOwedAuditEvents(t *testing.T) {
	w := newSQLiteWorld(t)
	defer func() { _ = w.st.Close() }()
	ctx := context.Background()

	prog := schedProgram{domain: dmAudit, ops: []schedOp{
		{kind: opAuditMutate, arg: 0},
		{kind: opAuditMutate, arg: 1},
	}}
	w.seedFixture(ctx, prog)
	baseC, baseU, _ := w.drainAudit(t)

	// The first audit append after this point fails: that mutation commits and
	// its event is owed, to be written by BackfillPendingAuditEvents.
	fs := faultstorage.NewFaultyStorage(w.st, nil)
	w.c.storage = fs
	fs.Arm(&faultstorage.FaultSpec{Method: "LogAuditEvent", NthCall: 1, Kind: faultstorage.KindError, Err: errors.New("injected audit failure")})

	observed := runSchedule(t, w, prog)
	for i, r := range observed {
		require.Equal(t, clOK, r.class, "op %d must succeed (the mutation commits, the audit is owed): %s", i, fmtResults(observed))
	}
	pending, err := w.st.CountPendingAuditEvents(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 1, pending, "the injected failure must leave exactly one audit event owed")

	require.NoError(t, checkAuditCountAndChain(t, w, prog, observed, baseC, baseU),
		"an owed event is backfilled exactly once: chain rows + pending == successful ops")
	pending, err = w.st.CountPendingAuditEvents(ctx)
	require.NoError(t, err)
	require.Zero(t, pending)
}
