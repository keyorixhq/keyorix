package core

// FIX-AUDIT-OUTAGE-ADMIN-CLI-1 item 3 (G9, ADR-112 Amendment 9 rule 1): the
// first-admin bootstrap writes user.created and project.created inside its own
// transaction. Before the fix both rows were written after the commit, best
// effort, so an audit outage left a new global admin (and the marker that closes
// bootstrap) with no audit record. Now a refused row rolls the bootstrap back,
// the token stays armed and the retry after the outage records both rows once.
// The outage is a trigger on audit_events, on SQLite and, with
// KEYORIX_TEST_PG_DSN, on PostgreSQL.

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

const bootstrapOutageTrigger = "bootstrap_audit_outage"

func TestBootstrapSystem_AuditOutage_InitializesNothing(t *testing.T) {
	for _, event := range []string{EventUserCreated, EventProjectCreated} {
		t.Run(event, func(t *testing.T) {
			t.Run("sqlite", func(t *testing.T) {
				db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "bootstrap.db")), &gorm.Config{Logger: logger.Discard})
				require.NoError(t, err)
				t.Cleanup(func() {
					if sqlDB, err := db.DB(); err == nil {
						_ = sqlDB.Close()
					}
				})
				require.NoError(t, db.AutoMigrate(
					&models.User{}, &models.Role{}, &models.Permission{}, &models.RolePermission{},
					&models.UserRole{}, &models.Group{}, &models.UserGroup{}, &models.GroupRole{},
					&models.Project{}, &models.Environment{}, &models.SystemMetadata{}, &models.AuditEvent{},
				))
				require.NoError(t, db.Exec("CREATE TRIGGER "+bootstrapOutageTrigger+" BEFORE INSERT ON audit_events FOR EACH ROW"+
					fmt.Sprintf(" WHEN NEW.event_type = '%s'", event)+
					" BEGIN SELECT RAISE(ABORT, 'injected audit outage'); END").Error)
				bootstrapAuditOutageCase(t, store.NewLocalStorage(db), event, func() {
					require.NoError(t, db.Exec("DROP TRIGGER IF EXISTS "+bootstrapOutageTrigger).Error)
				})
			})
			t.Run("postgres", func(t *testing.T) {
				dsn := pgMigratedDatabaseDSN(t, pgTestDSN(t))
				db := pgOpen(t, dsn)
				require.NoError(t, db.Exec("CREATE OR REPLACE FUNCTION "+bootstrapOutageTrigger+"() RETURNS trigger AS $$ BEGIN IF "+
					fmt.Sprintf("NEW.event_type = '%s'", event)+
					" THEN RAISE EXCEPTION 'injected audit outage'; END IF; RETURN NEW; END $$ LANGUAGE plpgsql").Error)
				require.NoError(t, db.Exec("CREATE TRIGGER "+bootstrapOutageTrigger+" BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION "+
					bootstrapOutageTrigger+"()").Error)
				bootstrapAuditOutageCase(t, store.NewLocalStorage(pgOpen(t, dsn)), event, func() {
					require.NoError(t, db.Exec("DROP TRIGGER IF EXISTS "+bootstrapOutageTrigger+" ON audit_events").Error)
				})
			})
		})
	}
}

// bootstrapAuditOutageCase runs a first-admin bootstrap while event's audit row
// is refused and requires that nothing was initialised; after endOutage the
// same token bootstraps the install and each row is recorded once.
func bootstrapAuditOutageCase(t *testing.T, st storage.Storage, event string, endOutage func()) {
	require.NoError(t, i18n.Initialize(&config.Config{
		Locale: config.LocaleConfig{Language: "en", FallbackLanguage: "en"},
	}))
	ctx := context.Background()
	c := NewKeyorixCore(st)
	c.SetBootstrapToken(retryToken)

	res, err := c.BootstrapSystem(ctx, goodRetryReq())
	require.Error(t, err, "bootstrap must fail when its %s row cannot be written", event)
	require.Nil(t, res)

	_, total, err := st.ListUsers(ctx, &storage.UserFilter{Page: 1, PageSize: 1})
	require.NoError(t, err)
	require.Zero(t, total, "an admin was created without its audit row")
	_, found, err := st.GetSystemMetadata(ctx, systemInitializedKey)
	require.NoError(t, err)
	require.False(t, found, "bootstrap was closed without its audit row")
	evs, _, err := st.GetAuditLogs(ctx, &storage.AuditFilter{Actions: []string{EventUserCreated, EventProjectCreated}})
	require.NoError(t, err)
	require.Empty(t, evs, "a rolled-back bootstrap left an audit row")

	endOutage()
	res, err = c.BootstrapSystem(ctx, goodRetryReq())
	require.NoError(t, err, "the bootstrap token must stay usable after a refused bootstrap")
	require.False(t, res.AlreadyInitialized)
	evs, _, err = st.GetAuditLogs(ctx, &storage.AuditFilter{Actions: []string{EventUserCreated, EventProjectCreated}})
	require.NoError(t, err)
	byType := map[string]int{}
	for _, e := range evs {
		byType[e.EventType]++
	}
	require.Equal(t, 1, byType[EventUserCreated])
	require.Equal(t, 1, byType[EventProjectCreated])
}
