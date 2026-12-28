package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// envCascadeExpected are the CASCADE rules of ENV-PURGE-REFS-1 written out on
// their own, not read from EnvironmentPurgeCascades, so dropping an entry there
// leaves a row behind here and fails the test (TestEnvironmentReferencesAreClassified
// catches a new column; this catches a lost one).
var envCascadeExpected = []EnvironmentPurgeCascade{
	{&models.UserRole{}, "user_roles", "environment_id"},
	{&models.GroupRole{}, "group_roles", "environment_id"},
	{&models.MachineIdentityRole{}, "machine_identity_roles", "environment_id"},
	{&models.DynamicSecretLease{}, "dynamic_secret_leases", "environment_id"},
	{&models.DynamicSecretConfig{}, "dynamic_secret_configs", "environment_id"},
	{&models.RotationPolicy{}, "rotation_policies", "environment_id"},
}

// envPurgeModels is the schema PurgeDeletedEnvironmentsBefore reads and writes:
// the environments, every cascaded table and every table that holds one back.
func envPurgeModels() []any {
	out := []any{&models.Project{}, &models.Environment{}, &models.SecretNode{}}
	for _, c := range envCascadeExpected {
		out = append(out, c.Model)
	}
	for _, c := range EnvironmentPurgeIndirectCascades() {
		out = append(out, c.Model)
	}
	for _, c := range EnvironmentPurgeCascades() {
		out = append(out, c.Model)
	}
	return out
}

// seedEnvPair creates one project with an environment to purge and one to keep,
// and backdates the first past the cutoff the tests purge at.
func seedEnvPair(t *testing.T, db *gorm.DB) (gone, kept uint) {
	t.Helper()
	p := &models.Project{Name: "app"}
	require.NoError(t, db.Create(p).Error)
	g := &models.Environment{Name: "gone", ProjectID: p.ID}
	k := &models.Environment{Name: "kept", ProjectID: p.ID}
	require.NoError(t, db.Create(g).Error)
	require.NoError(t, db.Create(k).Error)
	require.NoError(t, db.Model(&models.Environment{}).Where("id = ?", g.ID).
		Update("deleted_at", time.Now().UTC().AddDate(0, 0, -40)).Error)
	return g.ID, k.ID
}

func purgeEnvs(t *testing.T, db *gorm.DB) int64 {
	t.Helper()
	n, err := NewLocalStorage(db).PurgeDeletedEnvironmentsBefore(context.Background(), time.Now().UTC().AddDate(0, 0, -30))
	require.NoError(t, err)
	return n
}

func envRowCount(t *testing.T, db *gorm.DB, model any, column string, id uint) int64 {
	t.Helper()
	var n int64
	require.NoError(t, db.Unscoped().Model(model).Where(column+" = ?", id).Count(&n).Error)
	return n
}

// TestPurgeDeletedEnvironmentsBefore_EnvironmentReferences (ENV-PURGE-REFS-1
// item 1): purging an environment deleted on its own, project kept, deletes every
// CASCADE row of it (role grants of both shapes, dynamic-secret configs and
// finished leases, a lease of its config that names another environment, rotation
// policies) and leaves the same rows of a live environment alone.
func TestPurgeDeletedEnvironmentsBefore_EnvironmentReferences(t *testing.T) {
	for _, b := range purgeBackends(t, envPurgeModels()...) {
		t.Run(b.name, func(t *testing.T) {
			db := b.db
			gone, kept := seedEnvPair(t, db)
			cascades := envCascadeExpected
			for _, c := range cascades {
				for _, env := range []uint{gone, kept} {
					seedRowReferencing(t, db, c.Model, c.Column, env)
				}
			}
			// legacy {project_id: 0, environment_id: X} grants (ROLE-SHAPE-1)
			for _, m := range []any{&models.UserRole{UserID: 7, RoleID: 7}, &models.GroupRole{GroupID: 7, RoleID: 7},
				&models.MachineIdentityRole{MachineIdentityID: 7, RoleID: 7}} {
				require.NoError(t, db.Create(m).Error)
				require.NoError(t, db.Model(m).Where("role_id = 7").Update("environment_id", gone).Error)
			}
			var cfg models.DynamicSecretConfig
			require.NoError(t, db.Where("environment_id = ?", gone).First(&cfg).Error)
			stray := seedRowReferencing(t, db, &models.DynamicSecretLease{}, "project_id", 9001) // own lease_id
			require.NoError(t, db.Model(&models.DynamicSecretLease{}).Where("id = ?", stray).
				Updates(map[string]any{"config_id": cfg.ID, "environment_id": kept, "status": "revoked"}).Error)

			require.EqualValues(t, 1, purgeEnvs(t, db))

			require.Zero(t, envRowCount(t, db, &models.Environment{}, "id", gone))
			for _, c := range cascades {
				require.Zero(t, envRowCount(t, db, c.Model, c.Column, gone), "%s.%s of the purged environment must be deleted", c.Table, c.Column)
				require.EqualValues(t, 1, envRowCount(t, db, c.Model, c.Column, kept), "%s.%s of a live environment must stay", c.Table, c.Column)
			}
			require.Zero(t, envRowCount(t, db, &models.DynamicSecretLease{}, "id", stray),
				"a lease of the purged environment's config goes with the config")
		})
	}
}

// TestPurgeDeletedEnvironmentsBefore_HeldBack (ENV-PURGE-REFS-1 item 1): a
// lease that may still hold a credential on the target (active or revoke_failed,
// naming the environment or one of its configs) and any secret node of the
// environment (live, or soft-deleted and waiting for its own purge) keep the
// environment and all its rows; a revoked lease does not. Once the holder is gone
// the next purge takes it.
func TestPurgeDeletedEnvironmentsBefore_HeldBack(t *testing.T) {
	cases := []struct {
		name string
		seed func(t *testing.T, db *gorm.DB, env uint) (release func())
	}{
		{"active lease", leaseHold("active", false)},
		{"revoke_failed lease", leaseHold("revoke_failed", false)},
		{"active lease of the environment's config", leaseHold("active", true)},
		{"live folder", nodeHold(false)},
		{"soft-deleted secret before its purge date", nodeHold(true)},
	}
	for _, b := range purgeBackends(t, envPurgeModels()...) {
		for _, tc := range cases {
			t.Run(b.name+"/"+tc.name, func(t *testing.T) {
				db := b.db.Begin()
				t.Cleanup(func() { db.Rollback() })
				gone, _ := seedEnvPair(t, db)
				grant := &models.UserRole{UserID: 1, RoleID: 1, EnvironmentID: gone}
				require.NoError(t, db.Create(grant).Error)
				release := tc.seed(t, db, gone)

				require.Zero(t, purgeEnvs(t, db), "held back")
				require.EqualValues(t, 1, envRowCount(t, db, &models.Environment{}, "id", gone))
				require.EqualValues(t, 1, envRowCount(t, db, &models.UserRole{}, "environment_id", gone),
					"a held environment keeps its rows")

				release()
				require.EqualValues(t, 1, purgeEnvs(t, db), "taken by the next purge once released")
				require.Zero(t, envRowCount(t, db, &models.UserRole{}, "environment_id", gone))
			})
		}
	}
}

func leaseHold(status string, viaConfig bool) func(*testing.T, *gorm.DB, uint) func() {
	return func(t *testing.T, db *gorm.DB, env uint) func() {
		cfg := seedRowReferencing(t, db, &models.DynamicSecretConfig{}, "environment_id", env)
		lease := seedRowReferencing(t, db, &models.DynamicSecretLease{}, "config_id", cfg)
		leaseEnv := env
		if viaConfig {
			leaseEnv = env + 1000
		}
		require.NoError(t, db.Model(&models.DynamicSecretLease{}).Where("id = ?", lease).
			Updates(map[string]any{"environment_id": leaseEnv, "status": status}).Error)
		return func() {
			require.NoError(t, db.Model(&models.DynamicSecretLease{}).Where("id = ?", lease).Update("status", "revoked").Error)
		}
	}
}

func nodeHold(softDeleted bool) func(*testing.T, *gorm.DB, uint) func() {
	return func(t *testing.T, db *gorm.DB, env uint) func() {
		node := &models.SecretNode{Name: "n", EnvironmentID: env, IsSecret: softDeleted}
		require.NoError(t, db.Create(node).Error)
		if softDeleted {
			require.NoError(t, db.Delete(node).Error)
		}
		return func() {
			require.NoError(t, db.Unscoped().Delete(node).Error)
		}
	}
}

// TestConcurrency_PurgeDeletedEnvironmentsBefore_RestoreWinsRace: the environment
// purge now gathers its ids first and deletes after (it used to be one DELETE), so
// it is a #276 sibling. A RestoreEnvironment landing between the two keeps the
// environment and its grant.
func TestConcurrency_PurgeDeletedEnvironmentsBefore_RestoreWinsRace(t *testing.T) {
	db := purgeBackends(t, envPurgeModels()...)[0].db
	gone, _ := seedEnvPair(t, db)
	require.NoError(t, db.Create(&models.UserRole{UserID: 1, RoleID: 1, EnvironmentID: gone}).Error)

	var fired bool
	require.NoError(t, db.Callback().Delete().Before("gorm:delete").Register(
		"test:simulate-concurrent-restore-before-environment-role-delete",
		func(tx *gorm.DB) {
			if _, ok := tx.Statement.Dest.(*models.UserRole); !ok || fired {
				return
			}
			fired = true
			require.NoError(t, tx.Exec("UPDATE environments SET deleted_at = NULL WHERE id = ?", gone).Error)
		},
	))

	require.Zero(t, purgeEnvs(t, db), "the concurrently restored environment is not purged")
	require.True(t, fired, "the callback must fire, or the race window is not exercised")
	require.EqualValues(t, 1, envRowCount(t, db, &models.Environment{}, "id", gone))
	require.EqualValues(t, 1, envRowCount(t, db, &models.UserRole{}, "environment_id", gone),
		"the restored environment's grant survives")
}
