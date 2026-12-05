// catalog_read_failure_test.go — #5111: a catalog query that fails (a closed
// connection, a revoked privilege, a statement timeout) must never read as
// "the table or column is absent". The helpers behind the trigger installers
// and the integrity checkers used to return a bare bool, so a failed read
// skipped the install or switched the check off with nothing logged.
package store

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// failCatalogReads makes every catalog query on db fail (the table, column and
// trigger lookups the installers and the integrity checkers ask) while every
// other statement still runs, so the failure is the one a transient catalog
// error produces and not a closed database. It returns a counter of the queries
// it failed, so a test can assert the premise held.
func failCatalogReads(t *testing.T, db *gorm.DB) *atomic.Int64 {
	t.Helper()
	failed := &atomic.Int64{}
	fail := func(tx *gorm.DB) {
		q := strings.ToLower(tx.Statement.SQL.String())
		for _, marker := range []string{"sqlite_master", "information_schema", "pragma_table_info", "pg_trigger", "pg_class"} {
			if strings.Contains(q, marker) {
				failed.Add(1)
				_ = tx.AddError(errors.New("injected catalog read failure"))
				return
			}
		}
	}
	require.NoError(t, db.Callback().Raw().Before("gorm:raw").Register("test:fail_catalog_raw", fail))
	require.NoError(t, db.Callback().Row().Before("gorm:row").Register("test:fail_catalog_row", fail))
	require.NoError(t, db.Callback().Query().Before("gorm:query").Register("test:fail_catalog_query", fail))
	return failed
}

// TestCatalogReadFailure_InstallersReturnTheError: every installer that skips
// its work when a table or column looks absent returns the catalog error
// instead. Red before #5111: each returned nil and installed nothing.
func TestCatalogReadFailure_InstallersReturnTheError(t *testing.T) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			ls, _ := newPrincipalPermStorage(t, backend)
			failed := failCatalogReads(t, ls.db)

			installers := map[string]func() error{
				"role-permission generation triggers": func() error { return EnsureRolePermissionsGenerationTriggers(ls.db) },
				"secret node cache epoch":             func() error { return EnsureSecretNodeCacheEpoch(ls.db) },
				"secret version cache epoch":          func() error { return EnsureSecretVersionCacheEpoch(ls.db) },
			}
			if backend == "postgres" {
				installers["audit retention anchor trigger"] = func() error { return EnsureAuditRetentionAnchorTrigger(ls.db) }
				installers["secret suspend-marker trigger"] = func() error { return EnsureSecretSuspendMarkerTrigger(ls.db) }
			}
			for name, install := range installers {
				before := failed.Load()
				err := install()
				require.Greater(t, failed.Load(), before, "%s: the injected failure was never reached", name)
				require.Error(t, err, "%s: a failed catalog read was treated as an absent table or column", name)
				require.Contains(t, err.Error(), "injected catalog read failure", name)
			}
		})
	}
}

// TestCatalogReadFailure_IntegrityCheckIsNotSwitchedOff: when the catalog
// cannot be read, every integrity target still gets a checker (whose own
// queries then report the failure each tick) and the reason is logged. Red
// before #5111: no checker was built and nothing was logged.
func TestCatalogReadFailure_IntegrityCheckIsNotSwitchedOff(t *testing.T) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			ls, _ := newPrincipalPermStorage(t, backend)
			failed := failCatalogReads(t, ls.db)

			var logged []string
			checkers := ls.triggerIntegrityCheckers(func(format string, _ ...any) { logged = append(logged, format) })

			require.Positive(t, failed.Load(), "the injected failure was never reached")
			require.Len(t, checkers, 2, "an unreadable catalog dropped an integrity target")
			require.NotEmpty(t, logged, "an unreadable catalog was not logged")
		})
	}
}
