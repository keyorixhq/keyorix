// local_server_replica.go — the replica registry (#6330): one row per running
// server process, refreshed by a heartbeat, read by the audit purge to see whether
// an older replica is still live. Backed by the server_replicas table.
package store

import (
	"context"
	"errors"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"gorm.io/gorm/clause"
)

// RecordServerReplicaHeartbeat upserts the replica's row: an insert on the first
// call, then build_version, schema_epoch and last_heartbeat are refreshed and
// started_at is kept.
func (ls *LocalStorage) RecordServerReplicaHeartbeat(ctx context.Context, replica *models.ServerReplica) error {
	if replica == nil || replica.ReplicaID == "" {
		return errors.New("server replica heartbeat needs a replica id")
	}
	return ls.db.WithContext(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "replica_id"}},
		DoUpdates: clause.AssignmentColumns([]string{"build_version", "schema_epoch", "last_heartbeat"}),
	}).Create(replica).Error
}

// ListServerReplicasSeenSince returns the rows heard from at or after since,
// oldest start first.
func (ls *LocalStorage) ListServerReplicasSeenSince(ctx context.Context, since time.Time) ([]models.ServerReplica, error) {
	var out []models.ServerReplica
	err := ls.db.WithContext(ctx).Where("last_heartbeat >= ?", since).
		Order("started_at ASC, replica_id ASC").Find(&out).Error
	if err != nil {
		return nil, err
	}
	return out, nil
}
