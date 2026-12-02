// audit_outage_helpers_test.go: a real audit outage for #4720's tests. A
// trigger on audit_events refuses the insert inside the database, the way a
// full disk or a broken audit table refuses it in production, so the code under
// test needs no seam and the same test runs against main.
package admin

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const auditOutageTrigger = "keyorix_test_audit_outage"

// setAuditOutage makes db refuse every insert into audit_events (or, when
// eventType is not empty, every insert of that event type), the way a full
// disk or a broken audit table refuses it in production.
func setAuditOutage(t *testing.T, db *gorm.DB, eventType string) {
	t.Helper()
	switch db.Dialector.Name() {
	case "sqlite":
		when := ""
		if eventType != "" {
			when = fmt.Sprintf(" WHEN NEW.event_type = '%s'", eventType)
		}
		require.NoError(t, db.Exec("CREATE TRIGGER "+auditOutageTrigger+" BEFORE INSERT ON audit_events FOR EACH ROW"+when+
			" BEGIN SELECT RAISE(ABORT, 'injected audit outage'); END").Error)
	case "postgres":
		cond := "TRUE"
		if eventType != "" {
			cond = fmt.Sprintf("NEW.event_type = '%s'", eventType)
		}
		require.NoError(t, db.Exec("CREATE OR REPLACE FUNCTION "+auditOutageTrigger+"() RETURNS trigger AS $$ BEGIN IF "+cond+
			" THEN RAISE EXCEPTION 'injected audit outage'; END IF; RETURN NEW; END $$ LANGUAGE plpgsql").Error)
		require.NoError(t, db.Exec("CREATE TRIGGER "+auditOutageTrigger+" BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION "+
			auditOutageTrigger+"()").Error)
	default:
		t.Fatalf("setAuditOutage: unsupported dialect %q", db.Dialector.Name())
	}
}

// clearAuditOutage ends setAuditOutage's outage.
func clearAuditOutage(t *testing.T, db *gorm.DB) {
	t.Helper()
	if db.Dialector.Name() == "postgres" {
		require.NoError(t, db.Exec("DROP TRIGGER IF EXISTS "+auditOutageTrigger+" ON audit_events").Error)
		return
	}
	require.NoError(t, db.Exec("DROP TRIGGER IF EXISTS "+auditOutageTrigger).Error)
}

// withConfigDB opens cfg's database, runs fn and closes it again.
func withConfigDB(t *testing.T, cfg *config.Config, fn func(db *gorm.DB)) {
	t.Helper()
	db, err := storage.OpenGormDB(cfg)
	require.NoError(t, err)
	defer closeGormDB(db)
	fn(db)
}

func countEventsOfType(t *testing.T, db *gorm.DB, eventType string) int64 {
	t.Helper()
	var n int64
	require.NoError(t, db.Model(&models.AuditEvent{}).Where("event_type = ?", eventType).Count(&n).Error)
	return n
}

// withProbeDB opens the SQLite database at dbPath, runs fn and closes it again.
func withProbeDB(t *testing.T, dbPath string, fn func(db *gorm.DB)) {
	t.Helper()
	withConfigDB(t, &config.Config{Storage: config.StorageConfig{Type: "local", Database: config.DatabaseConfig{Path: dbPath}}}, fn)
}
