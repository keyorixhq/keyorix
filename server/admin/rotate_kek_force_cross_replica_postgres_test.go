package admin

// FABLE-INFOSEC-HA-1 F1 (decision D1): PostgreSQL, the default flock
// key_dir_lock, and a live replica holding the shared presence lock. A KEK
// change (`rotate-kek`, `migrate-provider`) with --force went past that lock
// and re-wrapped the DEK; the replica still running on the old key files then
// kept writing audit checkpoints under the old key, and every replica on the
// new key read the audit state as sticky BROKEN. The command must now refuse,
// as the DEK rotation does, and leave the key files as they were. Gated on
// KEYORIX_TEST_PG_DSN.

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/encryptionops"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/serverguard"
)

func TestAdminEncryptionKEKChange_Postgres_ForceNextToLiveReplica_Refused(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T)
		run     func() error
	}{
		{"rotate-kek", func(t *testing.T) {
			setBoolFlag(t, &encRotateKEKConfirm, true)
			t.Setenv(encryptionops.NewMasterPassphraseEnvVar, "kek-force-new-passphrase-1234")
		}, func() error { return runEncRotateKEK(encRotateKEKCmd, nil) }},
		{"migrate-provider", func(t *testing.T) {
			prepareMigrateProviderToFile(t, t.TempDir())
		}, func() error { return runEncMigrateProvider(encMigrateProviderCmd, nil) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const pass = "test-passphrase-1234"
			require.NoError(t, i18n.InitializeForTesting())
			t.Setenv("KEYORIX_MASTER_PASSWORD", pass)
			dsn := pgAdminIsolatedDatabaseDSN(t, pgAdminTestDSN(t))

			dir := t.TempDir()
			chdirTest(t, dir)
			encCfg := &config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}
			initSvc := encryption.NewService(encCfg, dir)
			require.NoError(t, initSvc.Initialize(pass))
			initSvc.Shutdown()
			configPathFlag = filepath.Join(dir, "keyorix.yaml")
			require.NoError(t, os.WriteFile(configPathFlag, []byte(fmt.Sprintf(`storage:
  type: postgres
  database:
    dsn: %q
  encryption:
    enabled: true
    dek_path: dek.key
    salt_path: kek.salt
`, dsn)), 0o600))
			cfg, err := loadConfig()
			require.NoError(t, err)
			_, err = createStorageClosedAtCleanup(t, cfg)
			require.NoError(t, err)
			before, err := os.ReadFile(filepath.Join(dir, "dek.key"))
			require.NoError(t, err)

			// The other replica: a live server holding the shared presence lock.
			presence, err := serverguard.AcquirePresence(cfg)
			require.NoError(t, err)
			defer presence.Release() //nolint:errcheck

			tc.prepare(t)
			forceFlag = true
			defer func() { forceFlag, lockBypass = false, "" }()
			out, runErr := captureStdout(t, tc.run)

			require.Error(t, runErr, "%s --force ran next to a live replica on PostgreSQL:\n%s", tc.name, out)
			assert.Contains(t, runErr.Error(), "--force cannot override it for a KEK change")
			assert.Contains(t, runErr.Error(), "stop every server that uses this database")
			// The effect, not only the error: the key files are untouched and
			// still open with the old passphrase.
			after, err := os.ReadFile(filepath.Join(dir, "dek.key"))
			require.NoError(t, err)
			assert.Equal(t, before, after, "the wrapped DEK changed although the command was refused")
			oldSvc := encryption.NewService(encCfg, dir)
			assert.NoError(t, oldSvc.Initialize(pass), "the key files no longer open with the old passphrase")
			oldSvc.Shutdown()
		})
	}
}
