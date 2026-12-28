package coretests

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/dynamic"
	"github.com/keyorixhq/keyorix/internal/dynamic/dynamictest"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlitedialect "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// TestDeleteEnvironment_RevokesItsDynamicSecretLeases (ENV-PURGE-REFS-1 item 2):
// deleting an environment revokes the live leases of its dynamic-secret configs
// on the target, as deleting a project does. Before, issue and renew refused in
// the deleted environment but a credential issued earlier stayed valid on the
// target database until its TTL ran out. A lease of another environment is
// untouched, and the config stays enabled so a restored environment works again.
func TestDeleteEnvironment_RevokesItsDynamicSecretLeases(t *testing.T) {
	t.Parallel()
	db, err := gorm.Open(sqlitedialect.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)
	require.NoError(t, db.AutoMigrate(&models.Project{}, &models.Environment{}, &models.SecretNode{}, &models.DynamicSecretConfig{},
		&models.DynamicSecretLease{}, &models.AuditEvent{}, &models.Role{}, &models.UserRole{}, &models.User{}, &models.Group{},
		&models.UserGroup{}, &models.GroupRole{}, &models.MachineIdentity{}, &models.MachineIdentityRole{}))

	enc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, t.TempDir())
	require.NoError(t, enc.Initialize("test-passphrase"))
	fake := &dynamictest.FakeEngine{NativeExpiry: true}
	c := core.NewKeyorixCore(store.NewLocalStorage(db))
	c.SetAuthEncryptor(enc)
	c.SetDynamicEngineFactory(func(string) (dynamic.CredentialEngine, error) { return fake, nil })
	ctx := context.Background()

	require.NoError(t, db.Create(&models.Project{ID: 1, Name: "p"}).Error)
	require.NoError(t, db.Create(&models.Environment{ID: 1, ProjectID: 1, Name: "preview"}).Error)
	require.NoError(t, db.Create(&models.Environment{ID: 2, ProjectID: 1, Name: "prod"}).Error)
	require.NoError(t, db.Create(&models.Role{ID: 1, Name: "admin", BypassesPermissionChecks: true}).Error)
	const actorID = uint(42)
	seedActiveActor(t, db, actorID)
	require.NoError(t, db.Create(&models.UserRole{UserID: actorID, RoleID: 1}).Error)
	seedActiveActor(t, db, 7)

	issue := func(env uint) (*models.DynamicSecretConfig, string) {
		cfg, err := c.CreateDynamicSecretConfig(ctx, &core.CreateDynamicSecretConfigRequest{
			Name: "db-" + map[uint]string{1: "preview", 2: "prod"}[env], ProjectID: 1, EnvironmentID: env,
			BackendType: "postgres", AdminDSN: "postgres://admin:s3cr3t@db.internal:5432/app",
			CreationTemplate:  "GRANT SELECT ON ALL TABLES IN SCHEMA public TO {{name}};",
			DefaultTTLSeconds: 3600, CreatedBy: "alice", ActorID: actorID,
		})
		require.NoError(t, err)
		lease, err := c.IssueLease(ctx, cfg.ID, 0, 7)
		require.NoError(t, err)
		return cfg, lease.LeaseID
	}
	goneCfg, goneLease := issue(1)
	_, keptLease := issue(2)

	require.NoError(t, c.DeleteEnvironment(ctx, 1))

	status := func(leaseID string) (models.DynamicSecretLease, string) {
		var l models.DynamicSecretLease
		require.NoError(t, db.Where("lease_id = ?", leaseID).First(&l).Error)
		return l, l.Status
	}
	gone, st := status(goneLease)
	require.Equal(t, "revoked", st, "a lease of the deleted environment is revoked, not left active until its TTL")
	require.Contains(t, fake.Revoked, gone.RoleName, "its credential is dropped on the target")
	require.Empty(t, gone.CredentialEnc, "the revoked lease keeps no credential")
	kept, st := status(keptLease)
	require.Equal(t, "active", st, "a lease of another environment is untouched")
	require.NotContains(t, fake.Revoked, kept.RoleName)

	var cfgAfter models.DynamicSecretConfig
	require.NoError(t, db.First(&cfgAfter, goneCfg.ID).Error)
	require.False(t, cfgAfter.Disabled, "the config is not disabled: a restored environment works again")
	var summary int64
	require.NoError(t, db.Model(&models.AuditEvent{}).Where("event_type = ?", "dynamic_secret.environment_cascade_revoke").
		Count(&summary).Error)
	require.EqualValues(t, 1, summary, "the cascade is audited")
}
