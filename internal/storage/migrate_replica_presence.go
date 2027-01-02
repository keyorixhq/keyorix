package storage

import (
	"fmt"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"gorm.io/gorm"
)

// createReplicaPresence creates the replica_presence table (ADR-142 section 8,
// schema epoch 23) on a database that does not have it. Additive: no existing
// table changes, and an older binary never reads it.
func createReplicaPresence(db *gorm.DB, exists bool) error {
	if !exists {
		if err := db.AutoMigrate(&models.ReplicaPresence{}); err != nil {
			return fmt.Errorf("failed to migrate replica_presence table: %w", err)
		}
	}
	return nil
}
