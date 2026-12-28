package admin

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestAdminBackupRestore_AfterEnvironmentPurge covers ENV-PURGE-REFS-1 item 1
// (FABLE-INFOSEC-PR6076-1 F-2): an environment deleted on its own, its project
// kept, with environment-scoped role grants, a dynamic-secret config with a
// finished lease and a rotation policy, is deleted through core and purged by
// core.PurgeExpiredSoftDeletes. `admin backup` and `admin restore` onto a clean
// host must succeed, and no row of the purged environment is left on either
// side, so no grant can come to life on a later environment that is given the
// same id. Before the fix the purge deleted only the environments row and
// restore refused the archive. SQLite always; PostgreSQL when
// KEYORIX_TEST_PG_DSN is set. Not t.Parallel(): package-level cobra flag vars
// and chdir.
func TestAdminBackupRestore_AfterEnvironmentPurge(t *testing.T) {
	backends := []string{"sqlite"}
	if os.Getenv("KEYORIX_TEST_PG_DSN") != "" {
		backends = append(backends, "postgres")
	}
	for _, backend := range backends {
		t.Run(backend, func(t *testing.T) { runRestoreAfterEnvironmentPurge(t, backend) })
	}
}

func runRestoreAfterEnvironmentPurge(t *testing.T, backend string) {
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", roundTripPassphrase)
	var pgBaseDSN string
	if backend == "postgres" {
		pgBaseDSN = bkPgBaseDSN(t)
	}
	srcDir := t.TempDir()
	chdirTest(t, srcDir)
	encCfg := &config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}
	encS := encryption.NewService(encCfg, srcDir)
	require.NoError(t, encS.Initialize(roundTripPassphrase))
	configPathFlag = bkConfigureBackend(t, backend, srcDir, pgBaseDSN)
	cfg, err := loadConfig()
	require.NoError(t, err)
	storeS, err := createStorageClosedAtCleanup(t, cfg)
	require.NoError(t, err)
	serveFirstAuditTick(t, cfg)
	gdbS, err := storage.OpenGormDB(cfg)
	require.NoError(t, err)
	coreS := core.NewKeyorixCore(storeS)
	coreS.SetSecretValueEncryptor(encS)
	ctx := context.Background()

	proj, err := coreS.CreateProject(ctx, "app", "stays")
	require.NoError(t, err)
	_, err = coreS.CreateEnvironment(ctx, proj.ID, "prod")
	require.NoError(t, err)
	// Created last, so the purged environment holds the highest environments id.
	gone, err := coreS.CreateEnvironment(ctx, proj.ID, "preview")
	require.NoError(t, err)

	user := models.User{Username: "eve", UsernameFolded: "eve", Email: "eve@example.test", IsActive: true}
	require.NoError(t, gdbS.Create(&user).Error)
	group := models.Group{Name: "preview-devs", NameFolded: "preview-devs"}
	require.NoError(t, gdbS.Create(&group).Error)
	role := models.Role{Name: "env-purge-reader", NameFolded: "env-purge-reader"}
	require.NoError(t, gdbS.Create(&role).Error)
	require.NoError(t, gdbS.Create(&models.UserRole{UserID: user.ID, RoleID: role.ID, ProjectID: proj.ID, EnvironmentID: gone.ID}).Error)
	require.NoError(t, gdbS.Create(&models.GroupRole{GroupID: group.ID, RoleID: role.ID, ProjectID: proj.ID, EnvironmentID: gone.ID}).Error)
	envID := gone.ID
	require.NoError(t, gdbS.Create(&models.RotationPolicy{Name: "monthly", Scope: "environment", ProjectID: &proj.ID,
		EnvironmentID: &envID, IntervalDays: 30, CreatedBy: "eve"}).Error)
	cfgRow := models.DynamicSecretConfig{Name: "pg", ProjectID: proj.ID, EnvironmentID: gone.ID, BackendType: "postgres",
		AdminDSNEnc: []byte("enc"), AdminDSNMeta: []byte("meta")}
	require.NoError(t, gdbS.Create(&cfgRow).Error)
	require.NoError(t, gdbS.Create(&models.DynamicSecretLease{ConfigID: cfgRow.ID, LeaseID: "lease-env-purge",
		ProjectID: proj.ID, EnvironmentID: gone.ID, Status: "revoked", IssuedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC()}).Error)

	require.NoError(t, coreS.DeleteEnvironment(ctx, gone.ID))
	require.NoError(t, gdbS.Unscoped().Model(&models.Environment{}).Where("id = ?", gone.ID).
		Update("deleted_at", time.Now().UTC().AddDate(0, 0, -40)).Error)
	res, err := coreS.PurgeExpiredSoftDeletes(ctx, time.Now().UTC().AddDate(0, 0, -30))
	require.NoError(t, err)
	require.EqualValues(t, 1, res.Environments, "the deleted environment is purged")

	archive := filepath.Join(t.TempDir(), "after-environment-purge.tar.gz")
	_, _, _, err = backupTables(t, archive)
	require.NoError(t, err)
	dstDir, out, rerr := restoreInto(t, backend, pgBaseDSN, archive)
	require.NoError(t, rerr, "[%s] restore must accept a backup taken after an environment purge: %s", backend, out)
	coreR, _, gdbR := wiredCore(t, dstDir, configPathFlag, roundTripPassphrase)

	var p models.Project
	require.NoError(t, gdbR.First(&p, proj.ID).Error, "the project stays")

	// A counter re-derived from MAX(id) may hand the purged id to the next
	// environment (SQLite does); that is safe only because nothing names it any
	// more. The floor (restore_historical_id_floor.go) keeps an id vacant while a
	// historical row or a token scope still names it.
	freshR, err := coreR.CreateEnvironment(ctx, proj.ID, "preview")
	require.NoError(t, err)
	freshS, err := coreS.CreateEnvironment(ctx, proj.ID, "preview")
	require.NoError(t, err)
	t.Logf("[%s] purged environment id %d; next id on the source %d, on the restored host %d", backend, gone.ID, freshS.ID, freshR.ID)
	for _, side := range []struct {
		name string
		db   *gorm.DB
		env  uint
	}{{"restored", gdbR, freshR.ID}, {"source", gdbS, freshS.ID}} {
		for _, m := range envScopedModels {
			var n int64
			require.NoError(t, side.db.Unscoped().Model(m).Where("environment_id IN ?", []uint{gone.ID, side.env}).Count(&n).Error)
			require.Zero(t, n, "[%s/%s] %T of the purged environment must be gone, not inherited by environment %d",
				backend, side.name, m, side.env)
		}
	}
}

// envScopedModels are the tables whose rows are scoped to one environment and
// would grant or configure something inside a new environment given the id.
var envScopedModels = []any{&models.UserRole{}, &models.GroupRole{}, &models.MachineIdentityRole{}, &models.RotationPolicy{},
	&models.DynamicSecretConfig{}, &models.DynamicSecretLease{}}
