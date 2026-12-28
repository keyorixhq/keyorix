package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestPurgeDeletedEnvironmentsBefore_SweepsOrphansOfEarlierPurges (ENV-PURGE-REFS-1
// item 1): an environment purged by an older version left its rows behind with
// only the environments row gone, and restore refuses every later backup over
// them. The next environment purge deletes them, even with no environment due:
// role grants of both shapes, rotation policies, a finished lease and a config
// with no lease left. A lease that may still hold a credential on the target
// (active, revoke_failed) is kept, and so is the config it names, for the
// expired-lease sweep. Rows of a live environment and rows that name no
// environment (0) stay. A second run deletes nothing more.
func TestPurgeDeletedEnvironmentsBefore_SweepsOrphansOfEarlierPurges(t *testing.T) {
	all := []any{&models.Project{}, &models.Environment{}, &models.SecretNode{}, &models.UserRole{}, &models.GroupRole{},
		&models.MachineIdentityRole{}, &models.DynamicSecretConfig{}, &models.DynamicSecretLease{}, &models.RotationPolicy{}}
	for _, b := range purgeBackends(t, all...) {
		t.Run(b.name, func(t *testing.T) {
			db := b.db
			p := &models.Project{Name: "app"}
			require.NoError(t, db.Create(p).Error)
			live := &models.Environment{Name: "live", ProjectID: p.ID}
			require.NoError(t, db.Create(live).Error)
			const gone = uint(4242) // purged by an older version: no environments row
			purge := func() int64 {
				t.Helper()
				n, err := NewLocalStorage(db).PurgeDeletedEnvironmentsBefore(context.Background(), time.Now().UTC().AddDate(0, 0, -30))
				require.NoError(t, err)
				return n
			}
			count := func(model any, where string, args ...any) int64 {
				t.Helper()
				var n int64
				require.NoError(t, db.Unscoped().Model(model).Where(where, args...).Count(&n).Error)
				return n
			}

			for _, env := range []uint{gone, live.ID} {
				require.NoError(t, db.Create(&models.UserRole{UserID: 1, RoleID: 1, ProjectID: p.ID, EnvironmentID: env}).Error)
				require.NoError(t, db.Create(&models.UserRole{UserID: 2, RoleID: 1, EnvironmentID: env}).Error) // legacy, no project
				require.NoError(t, db.Create(&models.GroupRole{GroupID: 1, RoleID: 1, ProjectID: p.ID, EnvironmentID: env}).Error)
				require.NoError(t, db.Create(&models.MachineIdentityRole{MachineIdentityID: 1, RoleID: 1, ProjectID: p.ID, EnvironmentID: env}).Error)
				e := env
				require.NoError(t, db.Create(&models.RotationPolicy{Name: "r", Scope: "environment", ProjectID: &p.ID, EnvironmentID: &e,
					IntervalDays: 30, CreatedBy: "a"}).Error)
			}
			require.NoError(t, db.Create(&models.UserRole{UserID: 3, RoleID: 1, ProjectID: p.ID}).Error) // project-wide grant, environment 0

			lease := func(cfg uint, env uint, id, status string) {
				t.Helper()
				require.NoError(t, db.Create(&models.DynamicSecretLease{ConfigID: cfg, LeaseID: id, ProjectID: p.ID, EnvironmentID: env,
					Status: status}).Error)
			}
			config := func(name string, env uint) uint {
				t.Helper()
				c := &models.DynamicSecretConfig{Name: name, ProjectID: p.ID, EnvironmentID: env, BackendType: "postgres"}
				require.NoError(t, db.Create(c).Error)
				return c.ID
			}
			finished := config("finished", gone)
			lease(finished, gone, "finished-1", "revoked")
			held := config("held", gone)
			lease(held, gone, "held-active", "active")
			lease(held, gone, "held-revoked", "revoked")
			heldFailed := config("held-failed", gone)
			lease(heldFailed, gone, "held-revoke-failed", "revoke_failed")
			// A finished lease of the orphan config that names a live environment
			// goes with the config's environment, as in a regular purge.
			lease(finished, live.ID, "stray", "revoked")
			liveCfg := config("live", live.ID)
			lease(liveCfg, live.ID, "live-revoked", "revoked")

			require.Zero(t, purge(), "no environment is due")

			for _, m := range []any{&models.UserRole{}, &models.GroupRole{}, &models.MachineIdentityRole{}, &models.RotationPolicy{}} {
				require.Zero(t, count(m, "environment_id = ?", gone), "%T of a purged environment is swept", m)
			}
			require.EqualValues(t, 2, count(&models.UserRole{}, "environment_id = ?", live.ID), "grants of a live environment stay")
			require.EqualValues(t, 1, count(&models.UserRole{}, "environment_id = 0"), "a grant with no environment stays")
			for _, m := range []any{&models.GroupRole{}, &models.MachineIdentityRole{}, &models.RotationPolicy{}} {
				require.EqualValues(t, 1, count(m, "environment_id = ?", live.ID), "%T of a live environment stays", m)
			}

			leases := func() []string {
				t.Helper()
				var ids []string
				require.NoError(t, db.Model(&models.DynamicSecretLease{}).Order("lease_id").Pluck("lease_id", &ids).Error)
				return ids
			}
			require.Equal(t, []string{"held-active", "held-revoke-failed", "live-revoked"}, leases(),
				"finished leases of the purged environment go (also one of its config naming a live environment); live ones stay for the sweep")
			require.Zero(t, count(&models.DynamicSecretConfig{}, "id = ?", finished), "a config with no lease left is swept")
			require.EqualValues(t, 1, count(&models.DynamicSecretConfig{}, "id = ?", held), "a config a live lease names stays")
			require.EqualValues(t, 1, count(&models.DynamicSecretConfig{}, "id = ?", heldFailed))
			require.EqualValues(t, 1, count(&models.DynamicSecretConfig{}, "id = ?", liveCfg))

			// The expired-lease sweep revokes the live ones; the next run takes them
			// and their configs.
			require.NoError(t, db.Model(&models.DynamicSecretLease{}).Where("lease_id IN ?", []string{"held-active", "held-revoke-failed"}).
				Update("status", "revoked").Error)
			require.Zero(t, purge())
			require.Equal(t, []string{"live-revoked"}, leases())
			require.Zero(t, count(&models.DynamicSecretConfig{}, "environment_id = ?", gone))
			require.Zero(t, purge(), "a clean database: nothing more to do")
			require.EqualValues(t, 1, count(&models.DynamicSecretConfig{}, "id = ?", liveCfg))
		})
	}
}
