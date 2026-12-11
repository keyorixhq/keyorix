package admin

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	sqlitedialect "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
)

// #5310: export-checkpoint writes the anchor provider as scheme://host only,
// also for a checkpoint anchored before #3762 whose row holds the full TSA URL
// with userinfo, a path and a query token.
func TestExportCheckpoint_AnchorProviderRedacted(t *testing.T) {
	resetVerifyAuditAndExportFlags(t)
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "keyorix.db")
	seedCheckpointedDB(t, dbPath)
	db, err := gorm.Open(sqlitedialect.Open(dbPath), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.Exec("UPDATE audit_checkpoints SET anchor_token = ?, anchor_provider = ?",
		[]byte("tok"), "rfc3161:https://tsauser:tsapass@tsa.example/x?k=tsatoken").Error)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	require.NoError(t, sqlDB.Close())

	configPathFlag = writeOfflineAnchorTestConfig(t, dir, dbPath, "")
	exportCheckpointOutput = filepath.Join(dir, "checkpoint-export.json")
	require.NoError(t, runExportCheckpoint(nil, nil))
	out, err := os.ReadFile(exportCheckpointOutput)
	require.NoError(t, err)
	require.Contains(t, string(out), `"anchor_provider": "rfc3161:https://tsa.example"`)
	for _, s := range []string{"tsauser", "tsapass", "tsatoken", "tsa.example/x"} {
		require.NotContains(t, string(out), s)
	}
}
