// local_audit_segment_restart.go — the one transaction that records a segment
// restart, for `keyorix-server admin audit restart-chain` (ADR-134 §4.4 step
// 1, AUDIT-RESTART-CMD-1): the audit_seals row gains the restart record and
// the new segment's genesis row is inserted, both or neither.
//
// Like the repair-row writer (local_audit_repair_row.go) it is not part of the
// audit write path: the flusher and LogAuditEvent never write a genesis row
// (version 4 is never written by the append path,
// audit_chain_hash_version.go). It is a method of
// *LocalStorage only, deliberately absent from the storage.Storage interface,
// so no request handler, RemoteStorage or core method reachable online can
// call it; the admin command reaches it by a type assertion while it holds the
// exclusive admin lock with every server stopped.
package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// ErrAuditSealsChanged: the audit_seals row no longer holds what the restart
// was planned against. Nothing was written.
var ErrAuditSealsChanged = errors.New("the audit_seals row changed since the restart was planned")

// auditGenesisEventType is declared in audit_chain_segment.go.
const auditSealsMetadataKey = "audit_seals"

// AuditSegmentRestart is what the restart transaction writes.
type AuditSegmentRestart struct {
	// OldSeals is the audit_seals row the record was built on (OldFound:
	// the row existed); NewSeals is that row with the signed record appended.
	OldSeals string
	OldFound bool
	NewSeals string
	// DeploymentID, Segment and RecordDigest bind the genesis row: its
	// prev_hash is auditGenesisPrevHash of them and its entry hash covers the
	// segment and the digest (version 4).
	DeploymentID string
	Segment      int
	RecordDigest string
	// At is the genesis row's event time.
	At time.Time
}

// AppendAuditSegmentRestart swaps audit_seals from OldSeals to NewSeals and
// inserts the genesis row of Segment, in one transaction under the audit
// chain's lock (PostgreSQL: the advisory lock every append takes; SQLite: the
// writer lock the transaction holds). It returns the genesis row's id. A row
// that no longer holds OldSeals is ErrAuditSealsChanged with nothing written.
func (ls *LocalStorage) AppendAuditSegmentRestart(ctx context.Context, r *AuditSegmentRestart) (uint, error) {
	if r == nil || r.NewSeals == "" || r.Segment < 2 || r.DeploymentID == "" || len(r.RecordDigest) != 64 || r.At.IsZero() {
		return 0, fmt.Errorf("segment restart: incomplete restart")
	}
	var id uint
	err := ls.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if tx.Dialector.Name() == "postgres" {
			if err := tx.Exec("SELECT pg_advisory_xact_lock(?)", int64(auditAdvisoryLockKey)).Error; err != nil {
				return err
			}
		}
		now := time.Now().UTC()
		var res *gorm.DB
		if r.OldFound {
			res = tx.Model(&models.SystemMetadata{}).Where("key = ? AND value = ?", auditSealsMetadataKey, r.OldSeals).
				Updates(map[string]any{"value": r.NewSeals, "updated_at": now})
		} else {
			res = tx.Clauses(clause.OnConflict{DoNothing: true}).
				Create(&models.SystemMetadata{Key: auditSealsMetadataKey, Value: r.NewSeals, UpdatedAt: now})
		}
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return ErrAuditSealsChanged
		}

		tr := true
		v := auditHashVersionGenesis
		prev := auditGenesisPrevHash(r.DeploymentID, r.Segment, r.RecordDigest)
		row := &models.AuditEvent{EventType: auditGenesisEventType, Success: &tr, ActorType: "system",
			Description: fmt.Sprintf("audit chain restarted: segment %d opened (record %s)", r.Segment, r.RecordDigest),
			EventTime:   r.At.UTC(), PrevHash: prev, EntryHash: "pending", HashVersion: &v}
		if err := tx.Create(row).Error; err != nil {
			return err
		}
		// Hash the row as stored (the backend's time precision), as the
		// verifier reads it back.
		var stored models.AuditEvent
		if err := tx.Where("id = ?", row.ID).Take(&stored).Error; err != nil {
			return err
		}
		hash := computeAuditGenesisEntryHash(&stored, prev, r.Segment, r.RecordDigest)
		if err := tx.Model(&models.AuditEvent{}).Where("id = ?", row.ID).Update("entry_hash", hash).Error; err != nil {
			return err
		}
		id = row.ID
		return nil
	})
	ls.invalidateAuditChainHead()
	if err != nil {
		return 0, fmt.Errorf("segment restart: %w", err)
	}
	return id, nil
}
