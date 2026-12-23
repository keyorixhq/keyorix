// local_audit_repair_row.go — the one statement that writes a proven original
// back into an existing audit_events row, for `keyorix-server admin audit
// repair-row` (ADR draft docs/adr-draft-audit-modified-row-repair.md §5.3 step
// 2; core.ApplyAuditRowRepair's restorer).
//
// It is not part of the audit write path: the flusher and LogAuditEvent only
// ever append. It is a method of *LocalStorage only, deliberately absent from
// the storage.Storage interface, so no request handler, RemoteStorage or core
// method reachable online can call it; the admin command reaches it by a type
// assertion while it holds the exclusive admin lock with every server stopped.
// audit_events carries no trigger (the only audit trigger is on
// system_metadata, audit_retention_anchor_trigger.go).
package store

import (
	"context"
	"fmt"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// RestoreAuditEventRow overwrites the row with original.ID with original's
// columns (every column the entry hash covers, the hash version and the two
// hashes), in one UPDATE by primary key. It never inserts: a row that is not
// there is an error. machine_identity_id is restored only for a versioned
// original (hash version 3 hashes it, audit_chain_hash_version.go); on a
// legacy original, like request_id always, it is left as it is: the hash does
// not cover it, so no copy proves it, and a value read from an unproven copy
// must not be presented as the certified original. Core checks the row
// carries its certified hash afterwards.
func (ls *LocalStorage) RestoreAuditEventRow(ctx context.Context, original *models.AuditEvent) error {
	if original == nil || original.ID == 0 {
		return fmt.Errorf("restore audit row: no row id")
	}
	cols := map[string]any{
		"event_type":      original.EventType,
		"user_id":         original.UserID,
		"secret_node_id":  original.SecretNodeID,
		"project_id":      original.ProjectID,
		"ip_address":      original.IPAddress,
		"description":     original.Description,
		"success":         original.Success,
		"event_time":      original.EventTime.UTC(),
		"diff":            original.Diff,
		"impersonated_by": original.ImpersonatedBy,
		"acting_as":       original.ActingAs,
		"impersonation":   original.Impersonation,
		"actor_type":      original.ActorType,
		"prev_hash":       original.PrevHash,
		"entry_hash":      original.EntryHash,
		"hash_version":    original.HashVersion,
	}
	if original.HashVersion != nil {
		cols["machine_identity_id"] = original.MachineIdentityID
	}
	res := ls.db.WithContext(ctx).Model(&models.AuditEvent{}).Where("id = ?", original.ID).Updates(cols)
	// The row may be the chain head: the next append must re-read it.
	ls.invalidateAuditChainHead()
	if res.Error != nil {
		return fmt.Errorf("restore audit event #%d: %w", original.ID, res.Error)
	}
	if res.RowsAffected != 1 {
		return fmt.Errorf("restore audit event #%d: %d rows updated, want 1", original.ID, res.RowsAffected)
	}
	return nil
}
