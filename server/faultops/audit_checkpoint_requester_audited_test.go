package faultops

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestAuditCheckpoint_OnDemandWriteRecordsRequester: an on-demand checkpoint over REST
// or gRPC writes one audit.checkpoint_written row attributed to the caller. The
// checkpoint row proves the chain head but not who asked for it; before this the two
// ops were in knownUnauditedOperations (REVIEW-5533-DEEP-1 M1), now FuzzAuditCompleteness
// oracle 1 asserts on them like on every other op.
//
// The event type is spelled out, not core.EventAuditCheckpointWritten: it is a wire
// name SIEM rules match on, so a rename has to fail here too.
func TestAuditCheckpoint_OnDemandWriteRecordsRequester(t *testing.T) {
	const eventType = "audit.checkpoint_written"
	for _, key := range auditCheckpointOps {
		t.Run(key, func(t *testing.T) {
			var op *operation
			for i := range opCatalog {
				if opCatalog[i].Key == key {
					op = &opCatalog[i]
				}
			}
			require.NotNil(t, op, "%s is not in opCatalog", key)

			ctx := context.Background()
			w := newFaultWorld(t, nil)
			state, err := op.Setup(ctx, w)
			require.NoError(t, err)
			drainAllBackgroundGoroutines()
			before := maxAuditEventID(w)

			res, err := op.Execute(ctx, w, state)
			require.NoError(t, err)
			require.True(t, res.Success, "premise: the checkpoint write must succeed: %+v", res)
			drainAllBackgroundGoroutines()

			var admin models.User
			require.NoError(t, w.db.Where("username = ?", "faultadmin").First(&admin).Error)
			var rows []models.AuditEvent
			require.NoError(t, w.db.Where("id > ? AND event_type = ?", before, eventType).
				Find(&rows).Error)
			require.Len(t, rows, 1, "one %s row per on-demand checkpoint", eventType)
			require.NotNil(t, rows[0].UserID, "the row names the requester")
			require.Equal(t, admin.ID, *rows[0].UserID)
		})
	}
}
