package admin

// AUDIT-EXPORT-WRAP-1 item 1 (ADR-112 Amendment 9 rule 8): `admin audit
// export-checkpoint` writes its audit row before the export file, as the
// checkpoint-key export does since FIX-AUDIT-OUTAGE-ADMIN-CLI-1. Before the fix
// it wrote the signed chain head to --output and then recorded the row best
// effort (recordAdminAction): an audit outage left the export in place with a
// printed note and exit 0. The outage is a trigger in the database
// (setAuditOutage), on SQLite and, with KEYORIX_TEST_PG_DSN, on PostgreSQL.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
)

func TestExportCheckpoint_AuditOutage_WritesNoFile(t *testing.T) {
	const event = "admin.audit_checkpoint_exported"
	keyMaterialBackends(t, func(t *testing.T, cfg *config.Config, _ string) {
		if isPostgresStorage(cfg) {
			serveFirstAuditTick(t, cfg) // the SQLite fixture already holds a signed checkpoint
		}
		prev := exportCheckpointOutput
		t.Cleanup(func() { exportCheckpointOutput = prev })
		withConfigDB(t, cfg, func(db *gorm.DB) { setAuditOutage(t, db, event) })
		exportFile := filepath.Join(t.TempDir(), "checkpoint.json")
		exportCheckpointOutput = exportFile
		out, err := captureStdout(t, func() error { return runExportCheckpoint(nil, nil) })
		require.Error(t, err, "the export must fail when its audit row cannot be written; output:\n%s", out)
		require.ErrorIs(t, err, errAuditBeforeAction)
		require.NotContains(t, out, "note: could not record this action", "the outage must not be a printed note")
		require.NotContains(t, out, "Exported checkpoint")
		requireGone(t, exportFile)
		require.Zero(t, auditOutageCount(t, cfg, event))

		withConfigDB(t, cfg, func(db *gorm.DB) { clearAuditOutage(t, db) })
		out, err = captureStdout(t, func() error { return runExportCheckpoint(nil, nil) })
		require.NoError(t, err, "output:\n%s", out)
		require.Contains(t, out, "Exported checkpoint")
		require.FileExists(t, exportFile)
		require.Equal(t, int64(1), auditOutageCount(t, cfg, event))

		// A taken --output is refused before the row: no row for an export
		// that did not happen, and the earlier export is left as it was.
		before, err := os.ReadFile(exportFile) // #nosec G304 -- test temp file
		require.NoError(t, err)
		out, err = captureStdout(t, func() error { return runExportCheckpoint(nil, nil) })
		require.Error(t, err, "output:\n%s", out)
		require.Contains(t, err.Error(), "already exists")
		after, err := os.ReadFile(exportFile) // #nosec G304 -- test temp file
		require.NoError(t, err)
		require.Equal(t, before, after)
		require.Equal(t, int64(1), auditOutageCount(t, cfg, event))
	})
}
