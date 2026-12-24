package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestPurgeDeletedProjectsBefore_ProjectReferences (PURGE-LIFECYCLE-2 item 1)
// pins what each classification does to the rows, on every backend the purge
// tests run against: CASCADE rows (and the approvals under a cascaded request)
// are gone for the purged project and untouched for another project; HISTORICAL
// rows (audit, break-glass review, review campaign, connector pin, a machine
// identity's home project) are kept as they were; the machine identity's
// suspension marker is cleared.
func TestPurgeDeletedProjectsBefore_ProjectReferences(t *testing.T) {
	all := append(projectPurgeModels(), &models.AuditEvent{}, &models.BreakGlassActivation{},
		&models.AccessReviewCampaign{}, &models.ConnectorProjectBinding{})
	for _, b := range purgeBackends(t, all...) {
		t.Run(b.name, func(t *testing.T) {
			db := b.db
			count := func(model any, column string, id uint) int64 {
				var n int64
				require.NoError(t, db.Unscoped().Model(model).Where(column+" = ?", id).Count(&n).Error)
				return n
			}
			gone := &models.Project{Name: "gone"}
			kept := &models.Project{Name: "kept"}
			require.NoError(t, db.Create(gone).Error)
			require.NoError(t, db.Create(kept).Error)

			cascaded := ProjectPurgeCascades()
			for _, c := range cascaded {
				for _, pid := range []uint{gone.ID, kept.ID} {
					if _, ok := c.Model.(*models.SecretDependency); ok {
						// the endpoint pair is unique: give each project its own
						require.NoError(t, db.Create(&models.SecretDependency{
							ProjectID: pid, DependentSecretID: pid*10 + 1, DependsOnSecretID: pid*10 + 2}).Error)
						continue
					}
					seedRowReferencing(t, db, c.Model, c.Column, pid)
				}
			}
			var req models.AccessRequest
			require.NoError(t, db.Where("project_id = ?", gone.ID).First(&req).Error)
			seedRowReferencing(t, db, &models.AccessRequestApproval{}, "request_id", req.ID)

			historical := []any{&models.AuditEvent{}, &models.BreakGlassActivation{}, &models.AccessReviewCampaign{},
				&models.ConnectorProjectBinding{}, &models.MachineIdentity{}}
			for _, m := range historical {
				seedRowReferencing(t, db, m, "project_id", gone.ID)
			}
			suspendedAt := time.Now().UTC().Truncate(time.Second)
			require.NoError(t, db.Model(&models.MachineIdentity{}).Where("project_id = ?", gone.ID).
				Updates(map[string]any{"cascade_suspended_project_id": gone.ID, "cascade_suspended_at": suspendedAt}).Error)

			require.NoError(t, db.Model(&models.Project{}).Where("id = ?", gone.ID).
				Update("deleted_at", time.Now().UTC().AddDate(0, 0, -40)).Error)
			n, err := NewLocalStorage(db).PurgeDeletedProjectsBefore(context.Background(), time.Now().UTC().AddDate(0, 0, -30))
			require.NoError(t, err)
			require.EqualValues(t, 1, n)

			for _, c := range cascaded {
				require.Zero(t, count(c.Model, c.Column, gone.ID), "%T.%s of the purged project must be deleted", c.Model, c.Column)
				require.EqualValues(t, 1, count(c.Model, c.Column, kept.ID), "%T.%s of another project must stay", c.Model, c.Column)
			}
			var approvals int64
			require.NoError(t, db.Model(&models.AccessRequestApproval{}).Where("request_id = ?", req.ID).Count(&approvals).Error)
			require.Zero(t, approvals, "approvals under a purged project's request go with it")

			for _, m := range historical {
				require.EqualValues(t, 1, count(m, "project_id", gone.ID), "%T keeps naming the purged project", m)
			}
			var mi models.MachineIdentity
			require.NoError(t, db.First(&mi).Error)
			require.Zero(t, mi.CascadeSuspendedProjectID, "the suspension marker of a purged project is cleared")
			require.Nil(t, mi.CascadeSuspendedAt)
			require.EqualValues(t, gone.ID, mi.ProjectID)
		})
	}
}

// TestPurgeDeletedProjectsBefore_DropsPurgedProjectFromPendingGlobalInvitations
// (PURGE-LIFECYCLE-2 item 2): the assignment snapshot of a pending global
// invitation loses the purged project and keeps the others; an invitation left
// with no grant at all is revoked; accepted invitations and invitations that
// never named the project are untouched.
func TestPurgeDeletedProjectsBefore_DropsPurgedProjectFromPendingGlobalInvitations(t *testing.T) {
	for _, b := range purgeBackends(t, append(projectPurgeModels(), &models.AuditEvent{})...) {
		t.Run(b.name, func(t *testing.T) {
			db := b.db
			ls := NewLocalStorage(db)
			gone := &models.Project{Name: "gone"}
			live := &models.Project{Name: "live"}
			require.NoError(t, db.Create(gone).Error)
			require.NoError(t, db.Create(live).Error)
			snap := func(ids ...uint) string {
				out := "["
				for i, id := range ids {
					if i > 0 {
						out += ","
					}
					out += fmt.Sprintf(`{"ProjectID":%d,"Role":"project_viewer"}`, id)
				}
				return out + "]"
			}
			mk := func(email, state, sysRole, assignments string) uint {
				inv := &models.ProjectInvitation{Email: email, State: state, SystemRole: sysRole, AssignmentsJSON: assignments}
				require.NoError(t, db.Create(inv).Error)
				return inv.ID
			}
			mixed := mk("mixed@example.com", "pending", "", snap(gone.ID, live.ID))
			onlyGone := mk("only-gone@example.com", "pending", "", snap(gone.ID))
			withRole := mk("role@example.com", "pending", "system_auditor", snap(gone.ID))
			other := mk("other@example.com", "pending", "", snap(live.ID))
			accepted := mk("accepted@example.com", "accepted", "", snap(gone.ID))

			require.NoError(t, db.Model(&models.Project{}).Where("id = ?", gone.ID).
				Update("deleted_at", time.Now().UTC().AddDate(0, 0, -40)).Error)
			n, err := ls.PurgeDeletedProjectsBefore(context.Background(), time.Now().UTC().AddDate(0, 0, -30))
			require.NoError(t, err)
			require.EqualValues(t, 1, n)

			get := func(id uint) models.ProjectInvitation {
				var inv models.ProjectInvitation
				require.NoError(t, db.First(&inv, id).Error)
				return inv
			}
			require.JSONEq(t, `[{"ProjectID":`+fmt.Sprint(live.ID)+`,"Role":"project_viewer"}]`, get(mixed).AssignmentsJSON)
			require.Equal(t, "pending", get(mixed).State)

			r := get(onlyGone)
			require.Equal(t, "revoked", r.State, "nothing left to grant: accepting it would create an empty account")
			require.NotNil(t, r.RevokedAt)
			require.Empty(t, r.AssignmentsJSON)

			w := get(withRole)
			require.Equal(t, "pending", w.State, "the system role still applies")
			require.Empty(t, w.AssignmentsJSON)

			require.Equal(t, snap(live.ID), get(other).AssignmentsJSON)
			require.Equal(t, snap(gone.ID), get(accepted).AssignmentsJSON, "an accepted invitation is history")
		})
	}
}
