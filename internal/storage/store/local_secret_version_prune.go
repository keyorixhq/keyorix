// local_secret_version_prune.go — removal of old secret versions while the secret
// lives (INFOSEC-VERSION-RETENTION-1): the per-project version limit
// (projects.keep_versions / secrets.keep_versions) and the operator command that
// keeps only the current version after a leak. The secret purge
// (PurgeDeletedSecretsBefore) is the other delete of secret_versions rows.
package store

import (
	"context"
	"fmt"
	"time"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// PruneSecretVersions hard-deletes every version of secretID except the keep
// newest by version_number, and returns how many versions it removed. The rows
// that reference a removed version (the version-keyed entries of
// SecretPurgeCascades, so a new one is followed here too) go first, in the same
// transaction, so the prune leaves no orphan for restore's dangling-reference
// check. secret_access_logs.secret_version_id stays: it is a historical
// reference, as for the purge.
//
// The newest version is found by reading, not assumed, so a version committed by
// a concurrent writer after this read is simply newer than the cutoff and kept:
// a prune can leave more than keep versions for a moment, never fewer, and never
// removes the current one. keep below 1 is refused.
//
// oldestKept is the version_number of that cutoff (the oldest of the versions the
// prune kept; with fewer than keep versions, the oldest there is; 0 for none). It
// comes from the same read that decides the removal, so with keep 1 it is the
// current version the prune really kept even when another connection committed a
// newer one after the caller's own earlier read (PostgreSQL READ COMMITTED, #6468).
func (ls *LocalStorage) PruneSecretVersions(ctx context.Context, secretID uint, keep int) (int64, int, error) {
	if keep < 1 {
		return 0, 0, fmt.Errorf("prune versions of secret %d: keep %d is below 1, the current version is never removed", secretID, keep)
	}
	var removed int64
	var oldestKept int
	err := ls.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var cutoff []int
		if err := tx.Model(&models.SecretVersion{}).Where(sqlWhereSecretNodeID, secretID).
			Order("version_number DESC, id DESC").Offset(keep-1).Limit(1).
			Pluck("version_number", &cutoff).Error; err != nil {
			return err
		}
		if len(cutoff) == 0 {
			// Fewer than keep versions: nothing to remove, the oldest there is stays.
			return tx.Model(&models.SecretVersion{}).Where(sqlWhereSecretNodeID, secretID).
				Select("COALESCE(MIN(version_number), 0)").Scan(&oldestKept).Error
		}
		oldestKept = cutoff[0]
		const older = "secret_node_id = ? AND version_number < ?"
		for _, c := range SecretPurgeCascades() {
			if c.Parent != PurgeParentSecretVersion {
				continue
			}
			ids := tx.Model(&models.SecretVersion{}).Select("id").Where(older, secretID, cutoff[0])
			if err := tx.Unscoped().Where(c.Column+" IN (?)", ids).Delete(c.Model).Error; err != nil {
				return fmt.Errorf("remove %s of old versions: %w", c.Table, err)
			}
		}
		res := tx.Where(older, secretID, cutoff[0]).Delete(&models.SecretVersion{})
		if res.Error != nil {
			return res.Error
		}
		removed = res.RowsAffected
		return nil
	})
	if err != nil {
		return 0, 0, fmt.Errorf("prune versions of secret %d: %w", secretID, err)
	}
	return removed, oldestKept, nil
}

// UpdateProjectKeepVersions sets projects.keep_versions on a live project row; nil
// writes NULL (follow secrets.keep_versions). GORM adds `deleted_at IS NULL` for
// this soft-delete model, so a deleted project is not resurrected (matched=false).
func (ls *LocalStorage) UpdateProjectKeepVersions(ctx context.Context, id uint, keep *int, updatedAt time.Time) (bool, error) {
	var v any
	if keep != nil {
		v = *keep
	}
	res := ls.db.WithContext(ctx).Model(&models.Project{}).Where("id = ?", id).
		Updates(map[string]any{"keep_versions": v, "updated_at": updatedAt.UTC()})
	if res.Error != nil {
		return false, fmt.Errorf("failed to update project version limit: %w", res.Error)
	}
	return res.RowsAffected == 1, nil
}
