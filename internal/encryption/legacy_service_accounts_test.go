package encryption

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/require"
)

// legacyTablesRefusal is ErrLegacyServiceAccountTables' text, matched as text
// so this file compiles, and fails on behaviour, against a tree before #2541;
// TestErrLegacyServiceAccountTables_Text keeps the two equal.
const legacyTablesRefusal = "the database still has the retired service-account tables"

// TestRotation_RefusesUnmigratedLegacyServiceAccountTables (#2541, ADR-113):
// on a database that still has api_clients or api_tokens (one the previous
// release last served, not yet migrated by this one), a DEK rotation, its
// preview, upgrade-aad and its dry run all refuse with
// ErrLegacyServiceAccountTables before writing a key file or a row. This
// binary no longer sweeps those tables, so rotating first could leave rows
// there sealed under a DEK the rotation deletes. Once the tables are gone the
// rotation runs.
func TestRotation_RefusesUnmigratedLegacyServiceAccountTables(t *testing.T) {
	for _, table := range []string{"api_clients", "api_tokens"} {
		t.Run(table, func(t *testing.T) {
			db := newTestDB(t)
			svc, dir := newTestService(t, "test-passphrase")
			t.Cleanup(svc.Shutdown)

			resetEnc, resetMeta, err := svc.EncryptSecretWithAAD([]byte("reset-token"), PasswordResetTokenAAD(4))
			require.NoError(t, err)
			require.NoError(t, db.Create(&models.PasswordReset{UserID: 4, Token: "h-legacy-tables", EncryptedToken: resetEnc, TokenMetadata: resetMeta}).Error)
			require.NoError(t, db.Exec("CREATE TABLE IF NOT EXISTS "+table+" (id integer primary key)").Error)

			dekPath := filepath.Join(dir, "dek.key")
			dekBefore, err := os.ReadFile(dekPath)
			require.NoError(t, err)
			keyVersion := svc.GetKeyVersion()

			_, err = svc.RotateDEKWithSweep("test-passphrase", db)
			require.ErrorContains(t, err, legacyTablesRefusal, "RotateDEKWithSweep")
			require.Contains(t, err.Error(), table)
			_, err = svc.PreviewRotationSweep(db)
			require.ErrorContains(t, err, legacyTablesRefusal, "PreviewRotationSweep")
			_, err = svc.UpgradeAuthAAD(db)
			require.ErrorContains(t, err, legacyTablesRefusal, "UpgradeAuthAAD")
			_, err = svc.PreviewAuthAADUpgrade(db)
			require.ErrorContains(t, err, legacyTablesRefusal, "PreviewAuthAADUpgrade")

			require.Equal(t, keyVersion, svc.GetKeyVersion(), "a refused rotation changed the key version")
			dekAfter, err := os.ReadFile(dekPath)
			require.NoError(t, err)
			require.True(t, bytes.Equal(dekBefore, dekAfter), "a refused rotation rewrote the DEK file")
			var reset models.PasswordReset
			require.NoError(t, db.First(&reset, "token = ?", "h-legacy-tables").Error)
			require.True(t, bytes.Equal(reset.EncryptedToken, resetEnc), "a refused rotation rewrote a row")

			// Control: once the migration has dropped the table, the rotation runs.
			require.NoError(t, db.Exec("DROP TABLE "+table).Error)
			result, err := svc.RotateDEKWithSweep("test-passphrase", db)
			require.NoError(t, err)
			require.Equal(t, 1, result.AccountResetsSwept)
			require.NotEqual(t, keyVersion, svc.GetKeyVersion())
		})
	}
}
