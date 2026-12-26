package core_test

// INFOSEC-LIVENESS-RECHECK-1 (FABLE-INFOSEC-RACE-1 C1, decision D-3 (a)):
// SetDynamicSecretConfigEnabled(true) checks project liveness before its write
// transaction; the store's enable UPDATE now re-checks the project with
// lockLiveParent in that transaction. A DeleteProject that commits in between
// makes the enable fail, so RestoreProject never brings back a minting config
// nobody enabled after the restore.

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/core/storage/storagetest"
	"github.com/keyorixhq/keyorix/internal/dynamic"
	"github.com/keyorixhq/keyorix/internal/dynamic/dynamictest"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

const livenessRecheckActor = uint(42)

// newLivenessRecheckDynamicFixture returns the database, a plain core (replica B),
// a disabled config in live project 1, and a constructor for a core over a hooked
// store (replica A).
func newLivenessRecheckDynamicFixture(t *testing.T) (*gorm.DB, *core.KeyorixCore, *models.DynamicSecretConfig, func(*storagetest.StoreHooks) *core.KeyorixCore) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(
		&models.Project{}, &models.Environment{}, &models.SecretNode{}, &models.SecretVersion{},
		&models.ShareRecord{}, &models.AccessRequest{}, &models.SecretACL{}, &models.MachineIdentity{}, &models.MachineIdentityRole{}, &models.DynamicSecretConfig{}, &models.DynamicSecretLease{},
		&models.AuditEvent{}, &models.Role{}, &models.UserRole{}, &models.Group{},
		&models.UserGroup{}, &models.GroupRole{}, &models.User{}, &models.PendingAuditEvent{}))
	require.NoError(t, db.Create(&models.User{ID: livenessRecheckActor, Username: "alice", Email: "alice@example.test", IsActive: true, AccountState: core.AccountActive}).Error)
	require.NoError(t, db.Create(&models.Project{ID: 1, Name: "p"}).Error)
	require.NoError(t, db.Create(&models.Environment{ID: 1, ProjectID: 1, Name: "env"}).Error)
	require.NoError(t, db.Create(&models.Role{ID: 1, Name: "admin", BypassesPermissionChecks: true}).Error)
	require.NoError(t, db.Create(&models.UserRole{UserID: livenessRecheckActor, RoleID: 1}).Error)

	enc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, t.TempDir())
	require.NoError(t, enc.Initialize("test-passphrase"))
	fake := &dynamictest.FakeEngine{NativeExpiry: true}
	base := store.NewLocalStorage(db)
	newCore := func(st storage.Storage) *core.KeyorixCore {
		c := core.NewKeyorixCore(st)
		c.SetAuthEncryptor(enc)
		c.SetDynamicEngineFactory(func(string) (dynamic.CredentialEngine, error) { return fake, nil })
		return c
	}
	cB := newCore(base)
	cfg, err := cB.CreateDynamicSecretConfig(context.Background(), &core.CreateDynamicSecretConfigRequest{
		Name: "app-db", ProjectID: 1, EnvironmentID: 1, BackendType: "postgres",
		AdminDSN:          "postgres://admin:s3cr3t@db.internal:5432/app",
		CreationTemplate:  "GRANT SELECT ON ALL TABLES IN SCHEMA public TO {{name}};",
		DefaultTTLSeconds: 3600, CreatedBy: "alice", ActorID: livenessRecheckActor,
	})
	require.NoError(t, err)
	// An admin disabled the config while the project was live (incident response).
	_, err = cB.SetDynamicSecretConfigEnabled(context.Background(), livenessRecheckActor, cfg.ID, false)
	require.NoError(t, err)
	return db, cB, cfg, func(h *storagetest.StoreHooks) *core.KeyorixCore { return newCore(storagetest.Hooked(base, h)) }
}

func TestLivenessRecheck_C1_EnableConfig_vs_DeleteProject(t *testing.T) {
	db, cB, cfg, hookedCore := newLivenessRecheckDynamicFixture(t)
	ctx := context.Background()

	// Replica A's first transaction after arming is preceded by replica B's
	// DeleteProject: the delete commits after A's pre-check, before A's write.
	var (
		armed  bool
		once   sync.Once
		delErr error
	)
	cA := hookedCore(&storagetest.StoreHooks{
		WithTransaction: func(next storage.Storage, ctx context.Context, fn func(storage.Storage) error) error {
			if armed {
				once.Do(func() { delErr = cB.DeleteProject(ctx, 0, 1, false) })
			}
			return next.WithTransaction(ctx, fn)
		},
	})
	armed = true
	_, enableErr := cA.SetDynamicSecretConfigEnabled(ctx, livenessRecheckActor, cfg.ID, true)
	armed = false
	require.NoError(t, delErr, "the interleaved DeleteProject must have committed")

	require.Error(t, enableErr, "the enable must fail: the project was deleted before its write")
	require.ErrorIs(t, enableErr, storage.ErrParentDeleted)
	var row models.DynamicSecretConfig
	require.NoError(t, db.First(&row, cfg.ID).Error)
	require.True(t, row.Disabled, "the config stays disabled under the deleted project")

	// After the restore the config does not mint until someone enables it.
	require.NoError(t, cB.RestoreProject(ctx, livenessRecheckActor, 1))
	lease, err := cB.IssueLease(ctx, cfg.ID, 0, livenessRecheckActor)
	require.Error(t, err, "a restored project's config stays disabled until an enable after the restore")
	require.Nil(t, lease)
}

// Negatives: enabling under a live project works; disabling under a deleted
// project is never gated (the kill switch).
func TestLivenessRecheck_C1_LegitimateEnableAndDisableUnchanged(t *testing.T) {
	db, cB, cfg, _ := newLivenessRecheckDynamicFixture(t)
	ctx := context.Background()

	got, err := cB.SetDynamicSecretConfigEnabled(ctx, livenessRecheckActor, cfg.ID, true)
	require.NoError(t, err)
	require.False(t, got.Disabled)
	lease, err := cB.IssueLease(ctx, cfg.ID, 0, livenessRecheckActor)
	require.NoError(t, err)
	require.NotNil(t, lease)

	// Re-enable after DeleteProject's cascade disabled it is refused by the
	// pre-check; the disable path below must still pass with the project gone.
	require.NoError(t, db.Model(&models.DynamicSecretConfig{}).Where("id = ?", cfg.ID).Update("disabled", false).Error)
	require.NoError(t, db.Delete(&models.Project{}, 1).Error)
	got, err = cB.SetDynamicSecretConfigEnabled(ctx, livenessRecheckActor, cfg.ID, false)
	require.NoError(t, err, "disabling is never gated on the project")
	require.True(t, got.Disabled)
}
