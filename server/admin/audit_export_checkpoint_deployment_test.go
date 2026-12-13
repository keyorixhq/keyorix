package admin

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlitedialect "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
)

// #5291: export-checkpoint names the deployment id the database holds, which
// the anchor needs to authenticate once the trail is bound, and refuses a
// malformed one rather than export an anchor that cannot authenticate.
func TestExportCheckpoint_CarriesDeploymentID(t *testing.T) {
	export := func(t *testing.T, row string) (string, error) {
		resetVerifyAuditAndExportFlags(t)
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "keyorix.db")
		seedCheckpointedDB(t, dbPath)
		if row != "" {
			db, err := gorm.Open(sqlitedialect.Open(dbPath), &gorm.Config{})
			require.NoError(t, err)
			require.NoError(t, db.Save(&models.SystemMetadata{Key: "audit_deployment_id", Value: row}).Error)
			sqlDB, err := db.DB()
			require.NoError(t, err)
			require.NoError(t, sqlDB.Close())
		}
		configPathFlag = writeOfflineAnchorTestConfig(t, dir, dbPath, "")
		exportCheckpointOutput = filepath.Join(dir, "checkpoint-export.json")
		if err := runExportCheckpoint(nil, nil); err != nil {
			return "", err
		}
		out, err := os.ReadFile(exportCheckpointOutput)
		require.NoError(t, err)
		return string(out), nil
	}

	out, err := export(t, "")
	require.NoError(t, err)
	require.NotContains(t, out, "deployment_id")

	out, err = export(t, "dep-A")
	require.NoError(t, err)
	require.Contains(t, out, `"deployment_id": "dep-A"`)

	_, err = export(t, "dep A\x1fx")
	require.ErrorContains(t, err, "audit_deployment_id row is malformed")
}
