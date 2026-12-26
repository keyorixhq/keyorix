package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestPurgeDeletedProjectsBefore_LegacyEnvOnlyGrants (PURGE-LIFECYCLE-2,
// REVIEW-6076-DEEP-3 MEDIUM-1): a legacy grant scoped {project_id: 0,
// environment_id: X} (ROLE-SHAPE-1, never migrated) names the environment alone, so
// the purge's project_id deletes miss it. When X belongs to a purged project the
// grant is deleted with the project; the same shape on a kept project's environment
// stays.
func TestPurgeDeletedProjectsBefore_LegacyEnvOnlyGrants(t *testing.T) {
	grants := []any{&models.UserRole{}, &models.GroupRole{}, &models.MachineIdentityRole{}}
	for _, b := range purgeBackends(t, append(projectPurgeModels(), &models.Environment{})...) {
		t.Run(b.name, func(t *testing.T) {
			db := b.db
			count := func(model any, envID uint) int64 {
				var n int64
				require.NoError(t, db.Model(model).Where("project_id = 0 AND environment_id = ?", envID).Count(&n).Error)
				return n
			}
			gone := &models.Project{Name: "gone"}
			kept := &models.Project{Name: "kept"}
			require.NoError(t, db.Create(gone).Error)
			require.NoError(t, db.Create(kept).Error)
			goneEnv := &models.Environment{ProjectID: gone.ID, Name: "prod"}
			keptEnv := &models.Environment{ProjectID: kept.ID, Name: "prod"}
			require.NoError(t, db.Create(goneEnv).Error)
			require.NoError(t, db.Create(keptEnv).Error)
			for _, m := range grants {
				seedRowReferencing(t, db, m, "environment_id", goneEnv.ID)
				seedRowReferencing(t, db, m, "environment_id", keptEnv.ID)
				require.EqualValues(t, 1, count(m, goneEnv.ID), "%T fixture", m)
			}

			require.NoError(t, db.Model(&models.Project{}).Where("id = ?", gone.ID).
				Update("deleted_at", time.Now().UTC().AddDate(0, 0, -40)).Error)
			n, err := NewLocalStorage(db).PurgeDeletedProjectsBefore(context.Background(), time.Now().UTC().AddDate(0, 0, -30))
			require.NoError(t, err)
			require.EqualValues(t, 1, n)

			for _, m := range grants {
				require.Zero(t, count(m, goneEnv.ID), "%T: a legacy env-only grant of a purged project's environment must go with it", m)
				require.EqualValues(t, 1, count(m, keptEnv.ID), "%T: the same shape on a kept project's environment must stay", m)
			}
		})
	}
}
