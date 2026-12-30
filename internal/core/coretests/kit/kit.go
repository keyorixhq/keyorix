// Package kit holds the core-free test fixtures that both internal/core's
// in-package tests and internal/core/coretests use: a migrated in-memory
// SQLite store, the bootstrap admin's credentials, a folded test user and live
// scope projects. seedUserWithRole stays in the two _test.go wrappers: it
// inserts a user, and server/faultops treats a user insert in a non-test
// internal/core file as a production site needing lost-ack handling.
//
// It must NOT import internal/core: a core in-package test cannot import a
// package that imports core (import cycle in test), and the kit has to serve
// both sides while tests move (CORE-SPLIT plan section 3.1). The core-dependent
// glue (newBootstrappedCore: NewKeyorixCore plus BootstrapSystem) is a short
// wrapper in each of the two test packages instead.
//
// It is test-only: it lives under internal/core/coretests, so the R3 guard
// (internal/core/guards, srcpath.CoreTestOnlyDirs) refuses any import of it
// from a non-test file.
package kit

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/identity"
	kxstorage "github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// The bootstrap request newBootstrappedCore sends to BootstrapSystem, shared so
// both test packages seed the same first admin.
const (
	BootstrapToken            = "test-bootstrap-token"
	BootstrapAdminUsername    = "admin"
	BootstrapAdminEmail       = "admin@example.com"
	BootstrapAdminPassword    = "BootstrapPass123!"
	BootstrapAdminDisplayName = "Admin"
)

// MigratedSQLite initialises i18n, opens the in-memory SQLite database that
// memDialector names (sqlitedialect.Open(":memory:")), runs the production
// migration (kxstorage.MigrateExisting) on it and returns the store.
//
// The caller builds the dialector because the SQLite open guard
// (internal/storage TestSQLiteOpenPaths_AllGoThroughTheWriteGate) exempts
// _test.go files and test-fixture directories, not this non-test file: an
// in-memory test database has no write gate to go through.
func MigratedSQLite(t testing.TB, memDialector gorm.Dialector) *store.LocalStorage {
	t.Helper()
	require.NoError(t, i18n.Initialize(&config.Config{
		Locale: config.LocaleConfig{Language: "en", FallbackLanguage: "en"},
	}))
	return store.NewLocalStorage(MigratedSQLiteWith(t, memDialector, existingKey, kxstorage.MigrateExisting, &gorm.Config{}))
}

// existingKey names the template of kxstorage.MigrateExisting.
const existingKey = "migrate-existing"

// MigratedSQLiteWith is MigratedSQLite for a world that migrates with something
// other than kxstorage.MigrateExisting (AutoMigrate of one model set, plus any
// triggers). key names the migration: the first call with a key runs migrate on an
// empty in-memory database and keeps the image, every later call with the same key
// copies it, so migrate must be the same function for the same key (a key is a
// model set, not a test). cfg is the gorm.Config the returned database opens with.
// It does not initialise i18n: the caller's world does that as it did before.
func MigratedSQLiteWith(t testing.TB, memDialector gorm.Dialector, key string, migrate func(*gorm.DB) error, cfg *gorm.Config) *gorm.DB {
	t.Helper()
	// The migration costs far more than a database image copy, and it
	// produces the same bytes every time: run it once per test binary and give each
	// world its own private copy of the result (see schemaImage).
	image := schemaImage(t, memDialector, key, migrate)

	db, err := gorm.Open(memDialector, cfg)
	require.NoError(t, err)
	// Close the database when the test ends: an in-memory SQLite held open
	// leaks its cgo memory for the process lifetime (a fuzz worker builds one
	// world per input). Registered first, so it runs after every later cleanup.
	t.Cleanup(func() {
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	// A plain ":memory:" DSN gives every pooled connection its own separate,
	// empty database -- cap the pool at 1 so migration and every later query
	// share the single connection that actually has the schema (see
	// internal/testutil/fuzzworld.OpenSQLite for the same constraint).
	sqlDB, err := db.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)
	require.NoError(t, loadImage(sqlDB, image))
	return db
}

// WriteMigratedSQLiteFile writes a private copy of the migrated schema image to
// path, for the file-backed worlds (WAL, multi-connection) that cannot use an
// in-memory copy. The caller opens path afterwards with its own DSN; the file
// holds exactly what kxstorage.MigrateExisting leaves on an empty database.
// memDialector is built by the caller (sqlitedialect.Open(":memory:")), for the
// same reason as in MigratedSQLite.
func WriteMigratedSQLiteFile(t testing.TB, memDialector gorm.Dialector, path string) {
	t.Helper()
	WriteMigratedSQLiteFileWith(t, memDialector, existingKey, kxstorage.MigrateExisting, path)
}

// WriteMigratedSQLiteFileWith is WriteMigratedSQLiteFile for the keyed template of
// MigratedSQLiteWith.
func WriteMigratedSQLiteFileWith(t testing.TB, memDialector gorm.Dialector, key string, migrate func(*gorm.DB) error, path string) {
	t.Helper()
	image := schemaImage(t, memDialector, key, migrate)
	require.NoError(t, os.WriteFile(path, image, 0o600))
}

// schemaTemplate is the migrated database image of one dialector type and key. The
// image is only ever read after the Once: every world deserializes it into its
// own sqlite3 connection, so no two tests share a byte of database state.
type schemaTemplate struct {
	once  sync.Once
	image []byte
	err   error
}

var (
	schemaTemplatesMu sync.Mutex
	schemaTemplates   = map[string]*schemaTemplate{}
)

// schemaImage returns the serialized result of migrate on an empty in-memory
// database, building it on first use for each (dialector, key). A failed build fails every
// caller with the same error instead of falling back to a per-world migration:
// the migration would fail in that world too, and a silent fallback would hide
// a template that no longer matches what the worlds get.
func schemaImage(t testing.TB, memDialector gorm.Dialector, name string, migrate func(*gorm.DB) error) []byte {
	t.Helper()
	key := fmt.Sprintf("%T/%s/%s", memDialector, memDialector.Name(), name)
	schemaTemplatesMu.Lock()
	tpl := schemaTemplates[key]
	if tpl == nil {
		tpl = &schemaTemplate{}
		schemaTemplates[key] = tpl
	}
	schemaTemplatesMu.Unlock()
	tpl.once.Do(func() { tpl.image, tpl.err = buildImage(memDialector, migrate) })
	require.NoError(t, tpl.err, "build the migrated schema template")
	return tpl.image
}

func buildImage(memDialector gorm.Dialector, migrate func(*gorm.DB) error) ([]byte, error) {
	db, err := gorm.Open(memDialector, &gorm.Config{})
	if err != nil {
		return nil, err
	}
	sqlDB, err := db.DB()
	if err != nil {
		return nil, err
	}
	defer func() { _ = sqlDB.Close() }()
	sqlDB.SetMaxOpenConns(1)
	if err := migrate(db); err != nil {
		return nil, err
	}
	var image []byte
	err = rawConn(sqlDB, func(c any) error {
		s, ok := c.(interface{ Serialize() ([]byte, error) })
		if !ok {
			return fmt.Errorf("kit: sqlite driver connection %T cannot Serialize", c)
		}
		image, err = s.Serialize()
		return err
	})
	return image, err
}

// loadImage replaces the (empty) main database of sqlDB's single connection
// with a private copy of image. The pool is capped at one connection, so every
// later query runs on the connection that holds the copy.
func loadImage(sqlDB *sql.DB, image []byte) error {
	return rawConn(sqlDB, func(c any) error {
		d, ok := c.(interface{ Deserialize([]byte) error })
		if !ok {
			return fmt.Errorf("kit: sqlite driver connection %T cannot Deserialize", c)
		}
		return d.Deserialize(image)
	})
}

func rawConn(sqlDB *sql.DB, fn func(driverConn any) error) error {
	conn, err := sqlDB.Conn(context.Background())
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	return conn.Raw(fn)
}

// SQLiteTableNames returns every user table name (sqlite_% internal tables
// excluded) present in db.
func SQLiteTableNames(t testing.TB, db *gorm.DB) []string {
	t.Helper()
	var names []string
	require.NoError(t, db.Raw(
		"SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
	).Scan(&names).Error)
	return names
}

// FoldedTestUser builds a models.User with UsernameFolded/EmailFolded
// populated the same way core.CreateUser does (internal/core/users.go), for
// fixtures that call st.CreateUser directly instead of going through
// core.CreateUser. Without this, every such user gets an empty EmailFolded
// and collides with any other bypass-created active user under the real
// production schema's partial unique index uniq_users_email_folded_active
// (#117) -- invisible before newBootstrappedCore built its schema from a
// hand-picked AutoMigrate list that never created this index.
func FoldedTestUser(t testing.TB, username, email string) *models.User {
	t.Helper()
	foldedUsername, err := identity.NewFoldedName(username)
	require.NoError(t, err)
	foldedEmail, err := identity.NewFoldedName(email)
	require.NoError(t, err)
	return &models.User{
		Username:       username,
		UsernameFolded: foldedUsername.Folded(),
		Email:          email,
		EmailFolded:    foldedEmail.Folded(),
		IsActive:       true,
	}
}

// SeedLiveScopeProjects makes sure a live projects row exists for each id
// (creating it when absent, keeping one that is there). A scoped role grant
// authorizes only while its project row exists and is live
// (INV-STORE-scoped-grant-needs-live-scope-row), so a fixture that writes a
// user_roles/group_roles row at project N needs project N.
//
// A copy of internal/core live_scope_fixture_test.go seedLiveScopeProjects, which
// stays as it is until the move batch that takes that file to coretests deletes it.
func SeedLiveScopeProjects(t testing.TB, db *gorm.DB, ids ...uint) {
	t.Helper()
	for _, id := range ids {
		if id == 0 { // global: no row
			continue
		}
		require.NoError(t, db.Where(models.Project{ID: id}).
			Attrs(models.Project{Name: fmt.Sprintf("scope-proj-%d", id)}).
			FirstOrCreate(&models.Project{}).Error)
	}
}
