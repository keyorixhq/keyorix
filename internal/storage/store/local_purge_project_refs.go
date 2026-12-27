// local_purge_project_refs.go — the rows PurgeDeletedProjectsBefore deletes with
// a purged project beyond its own hand-written statements (role grants,
// dynamic-secret configs and leases, invitations, memberships): the requests,
// notifications, rotation policies, secret dependencies and project-scoped
// group memberships that name the project.
//
// Every column that references a project has exactly one answer, as for users
// (local_purge_user_refs.go) and secrets (local_purge_secret_refs.go):
//
//   - CASCADE: deleted in the purge's transaction (ProjectPurgeCascades, plus
//     ProjectPurgeIndirectCascades for the children of a cascaded table), or by
//     one of PurgeDeletedProjectsBefore's own statements.
//   - NULLIFIED: a row that outlives the project but whose project marker can
//     never be acted on again (ProjectPurgeNullifies): the purge clears it in the
//     same transaction.
//   - HISTORICAL: a record with its own lifetime that keeps naming the purged
//     project (audit trail, break-glass review, access-review evidence, a
//     machine identity's home project, a connector's fail-closed ownership pin); backupfmt.HistoricalReferences
//     lists those with a reason each, and restore's dangling-reference check
//     skips exactly them.
//
// TestProjectReferencesAreClassified (backupfmt/project_purge_refs_guard_test.go)
// fails when a new column referencing a project is in none of these.
package store

import (
	"encoding/json"
	"fmt"
	"time"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// ProjectPurgeCascade is one column holding a projects.id whose rows
// PurgeDeletedProjectsBefore deletes.
type ProjectPurgeCascade struct {
	Model  any
	Table  string
	Column string
}

// ProjectPurgeIndirectCascade is a table that references a CASCADED table (not
// the project itself): its rows go before the rows they reference.
type ProjectPurgeIndirectCascade struct {
	Model       any
	Table       string
	Column      string
	ParentTable string // the cascaded table the column references
}

// ProjectPurgeNullification is one column holding a projects.id that
// PurgeDeletedProjectsBefore sets to 0 instead of deleting the row. Also lists
// columns of the same row that only make sense together with it and are cleared
// to NULL in the same UPDATE.
type ProjectPurgeNullification struct {
	Model  any
	Column string
	Also   []string
}

// ProjectPurgeNullifies lists the columns the project purge clears.
//
// machine_identities.cascade_suspended_project_id (#3433): the marker a project
// soft-delete leaves on a machine identity it suspended, so RestoreProject can
// re-activate exactly that identity. The identity itself may belong to another
// project (or none), so it stays suspended; once the project is purged no restore
// can ever read the marker, and clearing it (with its timestamp) returns the row
// to the documented "0 / nil = none" state instead of naming a project that is gone.
func ProjectPurgeNullifies() []ProjectPurgeNullification {
	return []ProjectPurgeNullification{
		{&models.MachineIdentity{}, "cascade_suspended_project_id", []string{"cascade_suspended_at"}},
	}
}

// ProjectPurgeCascades lists every mutable table whose rows belong to a purged
// project and are deleted with it. Order is the deletion order.
//
// machine_identities.project_id is deliberately NOT here: it is HISTORICAL
// (backupfmt.HistoricalReferences). The identity is a principal that audit rows
// and attribution columns across the schema name, and it may hold live roles in
// other projects (a project soft-delete suspends only identities with none), so
// deleting it with its home project would silently revoke that access.
//
//   - access_requests: a request for access inside the project can never be
//     decided once the project is gone; the decisions are audit events, which stay.
//   - notifications: in-app inbox rows whose link points into the project.
//   - rotation_policies: configuration of the project's secrets.
//   - secret_dependencies: metadata edges between the project's secrets.
//   - user_groups: project-scoped group membership, a plain join row like the
//     user/group role grants the purge already removes.
func ProjectPurgeCascades() []ProjectPurgeCascade {
	return []ProjectPurgeCascade{
		{&models.AccessRequest{}, "access_requests", "project_id"},
		{&models.Notification{}, "notifications", "project_id"},
		{&models.RotationPolicy{}, "rotation_policies", "project_id"},
		{&models.SecretDependency{}, "secret_dependencies", "project_id"},
		{&models.UserGroup{}, "user_groups", "project_id"},
	}
}

// ProjectPurgeIndirectCascades lists the children of cascaded tables. They are
// deleted BEFORE the cascades above (children first).
func ProjectPurgeIndirectCascades() []ProjectPurgeIndirectCascade {
	return []ProjectPurgeIndirectCascade{
		{&models.AccessRequestApproval{}, "access_request_approvals", "request_id", "access_requests"},
	}
}

// purgeProjectReferences deletes every row classified CASCADE above and clears
// every column classified NULLIFIED. eligible returns a fresh subquery of the
// project ids being purged (a *gorm.DB is stateful, so one per use).
func purgeProjectReferences(tx *gorm.DB, eligible func() *gorm.DB) error {
	cascades := ProjectPurgeCascades()
	for _, c := range ProjectPurgeIndirectCascades() {
		var parents *gorm.DB
		for _, d := range cascades {
			if d.Table == c.ParentTable {
				parents = tx.Unscoped().Table(d.Table).Select("id").Where(d.Column+" IN (?)", eligible())
			}
		}
		if parents == nil {
			return fmt.Errorf("project purge: indirect cascade %s.%s names parent table %q, which is not a project-keyed cascade",
				c.Table, c.Column, c.ParentTable)
		}
		if e := tx.Unscoped().Where(c.Column+" IN (?)", parents).Delete(c.Model).Error; e != nil {
			return e
		}
	}
	for _, c := range cascades {
		if e := tx.Unscoped().Where(c.Column+" IN (?)", eligible()).Delete(c.Model).Error; e != nil {
			return e
		}
	}
	for _, n := range ProjectPurgeNullifies() {
		set := map[string]any{n.Column: 0}
		for _, a := range n.Also {
			set[a] = nil
		}
		// The write names its table (the full-row-writer sweep must resolve it), so a
		// model added to ProjectPurgeNullifies fails closed here until it has its own
		// write and its own SAFE-CAS review.
		if _, ok := n.Model.(*models.MachineIdentity); !ok {
			return fmt.Errorf("project purge: no write for nullified model %T (add one, reviewed against the full-row writers of its table)", n.Model)
		}
		// safe-cas-writer-ok: MachineIdentity: clears only the cascade-suspend marker of identities a purged project suspended, leaving state alone; TransitionMachineIdentityState's state CAS therefore still matches and a full-row write built on a read from before the purge would carry the marker back (transitionMachineInTx serialises on FOR UPDATE and re-reads; ClassifyMachineIdentity reads unlocked, a residual window, not covered by a test).
		if e := tx.Unscoped().Model(&models.MachineIdentity{}).Where(n.Column+" IN (?)", eligible()).Updates(set).Error; e != nil {
			return fmt.Errorf("project purge: clear %T.%s: %w", n.Model, n.Column, e)
		}
	}
	return nil
}

// purgeInvitationAssignments removes the purged projects from the snapshot a
// pending GLOBAL invitation carries (AssignmentsJSON, a JSON list of
// {ProjectID, Role}). No foreign key protects that text, so without this the
// invitation, accepted later, would grant a role at a project that no longer
// exists. An
// invitation left with no grant at all (no system role, no assignment) is
// revoked: accepting it would create an account with nothing. Other invitations
// are untouched; accepted and revoked ones are history.
func purgeInvitationAssignments(tx *gorm.DB, purged []uint) error {
	if len(purged) == 0 {
		return nil
	}
	gone := make(map[uint]bool, len(purged))
	for _, id := range purged {
		gone[id] = true
	}
	var pending []models.ProjectInvitation
	if e := tx.Where("project_id = 0 AND state = ? AND assignments_json <> ''", "pending").Find(&pending).Error; e != nil {
		return e
	}
	for _, inv := range pending {
		var raw []json.RawMessage
		if json.Unmarshal([]byte(inv.AssignmentsJSON), &raw) != nil {
			continue // not a snapshot this code wrote; leave it for the accept path to refuse
		}
		kept := make([]json.RawMessage, 0, len(raw))
		for _, r := range raw {
			var a struct{ ProjectID uint }
			if json.Unmarshal(r, &a) == nil && gone[a.ProjectID] {
				continue
			}
			kept = append(kept, r)
		}
		if len(kept) == len(raw) {
			continue
		}
		set := map[string]any{}
		if len(kept) == 0 && inv.SystemRole == "" {
			set["assignments_json"] = ""
			set["state"] = "revoked"
			set["revoked_at"] = time.Now().UTC()
		} else if len(kept) == 0 {
			set["assignments_json"] = ""
		} else {
			b, e := json.Marshal(kept)
			if e != nil {
				return e
			}
			set["assignments_json"] = string(b)
		}
		// safe-cas-writer-ok: ProjectInvitation: gated on state = 'pending' like UpdateProjectInvitation, whose every ledgered writer moves the row off pending in the same write: after either order the row is not pending with a stale snapshot, and this write misses a row that writer already moved.
		if e := tx.Model(&models.ProjectInvitation{}).Where("id = ? AND state = ?", inv.ID, "pending").Updates(set).Error; e != nil {
			return fmt.Errorf("project purge: drop purged projects from invitation %d: %w", inv.ID, e)
		}
	}
	return nil
}
