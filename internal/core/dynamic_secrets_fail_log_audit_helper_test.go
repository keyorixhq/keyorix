package core

import (
	"context"
	"fmt"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// failLogAuditEventStorage fails exactly the LogAuditEvent calls whose event type
// matches and lets every other call through. It does not wrap transactions.
func failLogAuditEventStorage(inner storage.Storage, eventType string) storage.Storage {
	return hooked(inner, &storeHooks{
		LogAuditEvent: func(next storage.Storage, ctx context.Context, event *models.AuditEvent) error {
			if event.EventType == eventType {
				return fmt.Errorf("fault-injected: %s audit write failed", eventType)
			}
			return next.LogAuditEvent(ctx, event)
		},
	})
}
