package storage

import (
	"fmt"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"gorm.io/gorm"
)

// createACMECache creates the acme_cache table (ADR-126 PR-11, schema epoch
// 12) on a database that does not have it. Additive: no existing table
// changes.
func createACMECache(db *gorm.DB, exists bool) error {
	if !exists {
		if err := db.AutoMigrate(&models.ACMECacheEntry{}); err != nil {
			return fmt.Errorf("failed to migrate acme_cache table: %w", err)
		}
	}
	return nil
}
