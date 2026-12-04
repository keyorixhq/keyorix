package storage

import (
	"fmt"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"gorm.io/gorm"
)

// createTLSCA creates the tls_ca table (ADR-126 PR-4, schema epoch 11) on a
// database that does not have it. Additive: no existing table changes.
func createTLSCA(db *gorm.DB, exists bool) error {
	if !exists {
		if err := db.AutoMigrate(&models.TLSCA{}); err != nil {
			return fmt.Errorf("failed to migrate tls_ca table: %w", err)
		}
	}
	return nil
}
