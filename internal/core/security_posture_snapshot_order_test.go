package core

// security_posture_snapshot_order_test.go — #4971: ReconcileSecurityPostureSnapshot
// writes the new snapshot BEFORE its audit events, inside the same transaction:
// the audit writes are the last statements of an audited transaction
// (mutation_audit_tx.go; on PostgreSQL the chain lock is held from the first
// append to the commit). Red on main: the snapshot was written after the
// events. That a refused event leaves the previous snapshot in place is
// postureSnapshotOutage (governance_audit_rows_test.go).

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	localstore "github.com/keyorixhq/keyorix/internal/storage/store"
)

func TestReconcileSecurityPostureSnapshot_SnapshotBeforeItsAuditRows(t *testing.T) {
	f := newCTAReviewSQLite(t)
	var (
		mu    sync.Mutex
		order []string
	)
	note := func(s string) {
		mu.Lock()
		defer mu.Unlock()
		order = append(order, s)
	}
	c := NewKeyorixCore(hooked(localstore.NewLocalStorage(f.dbA), &storeHooks{
		WrapTx: true,
		LogAuditEvent: func(next storage.Storage, ctx context.Context, e *models.AuditEvent) error {
			note("audit:" + e.EventType)
			return next.LogAuditEvent(ctx, e)
		},
		SetSystemMetadata: func(next storage.Storage, ctx context.Context, key, value string) error {
			if key == securityPostureSnapshotMetadataKey {
				note("snapshot")
			}
			return next.SetSystemMetadata(ctx, key, value)
		},
	}))
	ctx := context.Background()

	for _, tc := range []struct {
		name     string
		snapshot map[string]string
	}{
		{"first-start", map[string]string{"order.test_setting": "true"}},
		{"change", map[string]string{"order.test_setting": "false"}},
	} {
		mu.Lock()
		order = nil
		mu.Unlock()
		c.ReconcileSecurityPostureSnapshot(ctx, tc.snapshot)
		mu.Lock()
		got := append([]string(nil), order...)
		mu.Unlock()
		t.Logf("%s: %v", tc.name, got)
		require.GreaterOrEqual(t, len(got), 2, "%s: expected the snapshot and at least one audit row", tc.name)
		require.Equal(t, "snapshot", got[0],
			"#4971 %s: the snapshot must be written before the audit rows (the audit writes are the transaction's last statements)", tc.name)
		for _, s := range got[1:] {
			require.NotEqual(t, "snapshot", s, "%s: the snapshot is written once, before the rows", tc.name)
		}
	}
}
