// restore_historical_id_floor_test.go: a restore never issues again an id a
// purge kept as history (REVIEW-6076 MEDIUM-1). Before the floor, a restore
// onto a clean host re-derived the projects id from MAX(id) of the restored
// rows, so after purging the project with the highest id the next
// CreateProject took the purged id and inherited its machine identity and
// audit trail.
package admin

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// TestRestore_AfterProjectPurge_DoesNotReissuePurgedProjectID drives the real
// purge, `admin backup` and `admin restore` onto a clean host, then creates a
// project. SQLite always; PostgreSQL when KEYORIX_TEST_PG_DSN is set. Not
// t.Parallel(): package-level cobra flag vars and chdir.
func TestRestore_AfterProjectPurge_DoesNotReissuePurgedProjectID(t *testing.T) {
	backends := []string{"sqlite"}
	if os.Getenv("KEYORIX_TEST_PG_DSN") != "" {
		backends = append(backends, "postgres")
	}
	for _, backend := range backends {
		t.Run(backend, func(t *testing.T) { runRestoreAfterProjectPurgeIDReuse(t, backend) })
	}
}

func runRestoreAfterProjectPurgeIDReuse(t *testing.T, backend string) {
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

	_, err = coreS.CreateProject(ctx, "keep", "stays")
	require.NoError(t, err)
	gone, err := coreS.CreateProject(ctx, "gone", "purged")
	require.NoError(t, err)
	mi := &models.MachineIdentity{Name: "orphan-ci", ProjectID: gone.ID, State: "active", IdentityType: "ci"}
	require.NoError(t, gdbS.Create(mi).Error)

	past := time.Now().UTC().AddDate(0, 0, -40)
	for _, m := range []any{&models.Project{}, &models.Environment{}, &models.SecretNode{}} {
		col := "project_id"
		if _, ok := m.(*models.Project); ok {
			col = "id"
		}
		require.NoError(t, gdbS.Model(m).Where(col+" = ?", gone.ID).Update("deleted_at", past).Error)
	}
	ls := store.NewLocalStorage(gdbS)
	cutoff := time.Now().UTC().AddDate(0, 0, -30)
	n, err := ls.PurgeDeletedProjectsBefore(ctx, cutoff)
	require.NoError(t, err)
	require.EqualValues(t, 1, n, "the soft-deleted project must be purged")
	_, err = ls.PurgeDeletedSecretsBefore(ctx, cutoff) // core.PurgeExpiredSoftDeletes order: secrets, then environments
	require.NoError(t, err)
	_, err = ls.PurgeDeletedEnvironmentsBefore(ctx, cutoff)
	require.NoError(t, err)

	archive := filepath.Join(t.TempDir(), "after-project-purge.tar.gz")
	_, _, _, err = backupTables(t, archive)
	require.NoError(t, err)
	dstDir, out, rerr := restoreInto(t, backend, pgBaseDSN, archive)
	require.NoError(t, rerr, "restore: %s", out)
	coreR, _, gdbR := wiredCore(t, dstDir, configPathFlag, roundTripPassphrase)

	fresh, err := coreR.CreateProject(ctx, "unrelated-new", "someone else")
	require.NoError(t, err)
	var kept models.MachineIdentity
	require.NoError(t, gdbR.First(&kept, mi.ID).Error)
	require.Equal(t, gone.ID, kept.ProjectID, "the machine identity keeps its purged home project as history")
	require.Greater(t, fresh.ID, gone.ID,
		"[%s] restore reissued the purged project's id %d: machine identity %d now belongs to the new project", backend, gone.ID, kept.ID)
	listed, err := coreR.ListMachineIdentities(ctx, fresh.ID)
	require.NoError(t, err)
	require.Empty(t, listed, "[%s] the new project must not inherit the purged project's machine identity", backend)
}
