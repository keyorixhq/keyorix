// local_mfa_stepup_grant.go — MFAStepUpGrant persistence for LocalStorage.
// Each VerifyMFAStepUp call creates a new grant row; queries return the most
// recent non-expired one. Expired rows are kept for audit purposes, bounded by
// the PruneMFAStepUpGrants maintenance sweep (store-mfa-002) rather than kept
// indefinitely — see internal/core.KeyorixCore.PruneMFAStepUpGrants and its
// scheduler wiring in server/main.go (mfa_stepup_grant_prune).
package store

import (
	"context"
	"errors"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"gorm.io/gorm"
)

// CreateMFAStepUpGrant inserts grant and, in the same transaction, re-checks
// that its owner is still live (requireLiveCredentialOwner), rolling back if
// not. A step-up grant is a credential in the #2701 sense: VerifyMFAStepUp
// checks the account before its code check, and a suspend/deactivate/delete
// committing between that check and this insert used to leave a live grant
// behind (AUTH-AUDIT-2). The sweeps purge grants only after their own commit
// (purgeStepUpGrants), so a grant inserted after that purge was never swept.
// Write-then-check under lockLiveParent closes both orderings: either the
// sweep's row lock comes first and this re-check sees the blocked owner, or
// this transaction's FOR SHARE comes first and the sweep (and its post-commit
// purge) runs after this grant has committed.
func (ls *LocalStorage) CreateMFAStepUpGrant(ctx context.Context, grant *models.MFAStepUpGrant) error {
	return ls.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(grant).Error; err != nil {
			return err
		}
		return requireLiveCredentialOwner(tx, grant.UserID)
	})
}

func (ls *LocalStorage) GetActiveMFAStepUpGrant(ctx context.Context, userID uint, purpose models.MFAStepUpPurpose, now time.Time) (*models.MFAStepUpGrant, error) {
	var g models.MFAStepUpGrant
	err := ls.db.WithContext(ctx).
		Where("user_id = ? AND purpose = ? AND consumed_at IS NULL AND expires_at > ?", userID, purpose, now.UTC()).
		Order("expires_at DESC").
		First(&g).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return &g, nil
}

// ConsumeMFAStepUpGrant atomically marks every live (unconsumed, unexpired)
// grant for (userID, purpose) as consumed via a single conditional UPDATE —
// the same no-read-then-write-race shape as ConsumeMFARecoveryCode/
// ConsumeWebAuthnSession, so two near-simultaneous callers racing the same
// live grant can never both see RowsAffected > 0. Reports whether any grant
// was found (and thus consumed).
//
// Marking ALL matching rows (not just the newest) rather than selecting one
// specific row is deliberate: there should only ever be one live
// MFAStepUpPurposeReauth grant per user in practice (each FinishWebAuthnReauth
// mints a fresh one), but if more than one somehow coexists, single-use means
// none of them may go on to authorize a second action either.
func (ls *LocalStorage) ConsumeMFAStepUpGrant(ctx context.Context, userID uint, purpose models.MFAStepUpPurpose, now time.Time) (bool, error) {
	res := ls.db.WithContext(ctx).Model(&models.MFAStepUpGrant{}).
		Where("user_id = ? AND purpose = ? AND consumed_at IS NULL AND expires_at > ?", userID, purpose, now.UTC()).
		Update("consumed_at", now.UTC())
	if res.Error != nil {
		return false, res.Error
	}
	return res.RowsAffected > 0, nil
}

// ConsumeUndeliveredMFAStepUpGrants consumes only the grant(s) a refused write
// left behind: grantID when known, otherwise the live ones created at or after
// createdSince. created_at is compared in Go, not in SQL: it is stamped by the
// caller's clock (UTC under the server's NowFunc, host-local elsewhere), and
// SQLite compares the stored text, so an SQL bound in another zone would pick
// the wrong rows. Each UPDATE re-checks consumed_at, so a concurrent consume
// wins once and the returned IDs are exactly the rows this call consumed.
func (ls *LocalStorage) ConsumeUndeliveredMFAStepUpGrants(ctx context.Context, userID uint, purpose models.MFAStepUpPurpose, grantID uint, createdSince, now time.Time) ([]uint, error) {
	var consumed []uint
	err := ls.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		q := tx.Model(&models.MFAStepUpGrant{}).
			Where("user_id = ? AND purpose = ? AND consumed_at IS NULL AND expires_at > ?", userID, purpose, now.UTC())
		if grantID != 0 {
			q = q.Where("id = ?", grantID)
		}
		var live []models.MFAStepUpGrant
		if err := q.Find(&live).Error; err != nil {
			return err
		}
		for _, g := range live {
			if grantID == 0 && g.CreatedAt.Before(createdSince) {
				continue
			}
			res := tx.Model(&models.MFAStepUpGrant{}).
				Where("id = ? AND consumed_at IS NULL", g.ID).
				Update("consumed_at", now.UTC())
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected > 0 {
				consumed = append(consumed, g.ID)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return consumed, nil
}

func (ls *LocalStorage) DeleteMFAStepUpGrantsFor(ctx context.Context, userID uint) error {
	return ls.db.WithContext(ctx).
		Where("user_id = ?", userID).
		Delete(&models.MFAStepUpGrant{}).Error
}

// PruneMFAStepUpGrants deletes grants whose ExpiresAt predates `before` and
// returns how many were removed (store-mfa-002 maintenance sweep — see
// internal/core.KeyorixCore.PruneMFAStepUpGrants, the sole intended caller).
//
// G81 (ExpiresAt, this file's third recurrence): normalize `before` internally
// rather than trusting the caller — see GetAuditLogs. core.KeyorixCore's cutoff
// is derived from time.Now() (server-local, not guaranteed UTC), while
// MFAStepUpGrant.BeforeSave always normalizes ExpiresAt to UTC before writing;
// on SQLite (plain string comparison) a non-UTC `before` silently drifts from
// what's actually stored whenever the server process isn't pinned to TZ=UTC.
func (ls *LocalStorage) PruneMFAStepUpGrants(ctx context.Context, before time.Time) (int64, error) {
	res := ls.db.WithContext(ctx).Where("expires_at < ?", before.UTC()).Delete(&models.MFAStepUpGrant{})
	return res.RowsAffected, res.Error
}
