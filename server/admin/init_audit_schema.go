package admin

import (
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/tableprobe"
)

// hasAuditSchema is databaseHasAuditSchema on an open database. Not
// Migrator().HasTable: it reads a failed query as "no table", and init would
// then skip recording itself instead of failing (#5095).
func hasAuditSchema(db *gorm.DB) (bool, error) {
	return tableprobe.Exists(db, "audit_events")
}
