// local_mfa_stepup.go — MFA step-up token persistence for LocalStorage.
// One row per user (uniqueIndex on user_id); UpsertMFAStepupToken replaces it
// on each re-verification using ON CONFLICT, mirroring local_mfa.go's
// UpsertMFASecret pattern exactly.
package store

import (
	"context"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"gorm.io/gorm/clause"
)

// UpsertMFAStepupToken inserts or replaces the step-up record for userID,
// setting its expiry to expiresAt. A second MFA verification within the window
// extends the window cleanly (ON CONFLICT updates expires_at in place).
//
// expiresAt is normalised to UTC explicitly here (G81), not left to the
// model's BeforeSave hook alone: the ON CONFLICT DoUpdates clause below
// writes expires_at from its own raw map on the UPDATE branch of the upsert,
// which bypasses GORM model hooks entirely — only the INSERT branch (via
// Create) would ever see BeforeSave run. Normalising once here up front
// keeps both branches consistent regardless of which one actually fires.
func (ls *LocalStorage) UpsertMFAStepupToken(ctx context.Context, userID uint, expiresAt time.Time) error {
	expiresAt = expiresAt.UTC()
	tok := &models.MFAStepupToken{UserID: userID, ExpiresAt: expiresAt}
	return ls.db.WithContext(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "user_id"}},
		DoUpdates: clause.Assignments(map[string]any{"expires_at": expiresAt}),
	}).Create(tok).Error
}
