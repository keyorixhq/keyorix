// connect_read_audit_before_disclosure_test.go -- LOGIN-OUTAGE-SALVAGE-1 item 4.
//
// The Connect read-through's connect.secret_read success row is part of the
// disclosure: with its append faulted the route answers 503 audit_unavailable and
// the federated value appears nowhere in the response. With the audit log up the
// same op returns the value and writes exactly one connect.secret_read row.
//
// Red before the fix: core.ReadFederatedSecret dropped the append's result and the
// route answered 200 with the value and no row.
package faultops

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func connectReadOp(t *testing.T) *operation {
	t.Helper()
	for i := range opCatalog {
		if opCatalog[i].Key == connectReadKey {
			return &opCatalog[i]
		}
	}
	t.Fatalf("op %q is not in opCatalog", connectReadKey)
	return nil
}

func connectReadRows(t *testing.T, w *faultWorld) int64 {
	t.Helper()
	var n int64
	require.NoError(t, w.db.Model(&models.AuditEvent{}).Where("event_type = ?", core.EventConnectSecretRead).Count(&n).Error)
	return n
}

func TestConnectRead_AuditRowRefused_WithholdsTheValue(t *testing.T) {
	ctx := context.Background()
	op := connectReadOp(t)

	w := newFaultWorld(t, nil)
	state, err := op.Setup(ctx, w)
	require.NoError(t, err, "setup")
	drainAllBackgroundGoroutines()
	before := connectReadRows(t, w)

	w.faulty.Arm(&faultstorage.FaultSpec{
		Method: "LogAuditEvent", NthCall: 1, Kind: faultstorage.KindError, Err: errFuzzInjected,
	})
	result, execErr := op.Execute(ctx, w, state)
	fired := w.faulty.Fired() // before Arm(nil), which resets the latch
	w.faulty.Arm(nil)
	drainAllBackgroundGoroutines()

	require.True(t, fired, "the Connect read never appended its audit row through storage -- the premise of this test is gone")
	require.NoError(t, execErr, "transport error")
	require.False(t, result.Success, "the read succeeded although its connect.secret_read row was refused: %s", result.Detail)
	require.Contains(t, result.Detail, "HTTP 503", "a refused success row answers audit_unavailable")
	require.Contains(t, result.Detail, "audit_unavailable")
	require.NotContains(t, result.Detail, connectFuzzValue, "the federated value must not reach the client when its read was not recorded")
	require.Equal(t, before, connectReadRows(t, w))
}

func TestConnectRead_AuditUp_ReturnsTheValueWithOneRow(t *testing.T) {
	ctx := context.Background()
	op := connectReadOp(t)

	w := newFaultWorld(t, nil)
	state, err := op.Setup(ctx, w)
	require.NoError(t, err, "setup")
	drainAllBackgroundGoroutines()
	before := connectReadRows(t, w)

	result, execErr := op.Execute(ctx, w, state)
	drainAllBackgroundGoroutines()

	require.NoError(t, execErr, "transport error")
	require.True(t, result.Success, "%s", result.Detail)
	require.Contains(t, result.Detail, "HTTP 200")
	require.Contains(t, result.Detail, connectFuzzValue)
	require.EqualValues(t, 1, connectReadRows(t, w)-before, "exactly one connect.secret_read row per disclosure")
}
