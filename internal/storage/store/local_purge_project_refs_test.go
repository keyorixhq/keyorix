package store

import (
	"context"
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
