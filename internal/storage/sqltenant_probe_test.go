package storage

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/sqltenant"
	"github.com/keyorixhq/keyorix/internal/i18n"
)

// TestSQLTenantOracle_ProjectMembershipListIsTenantScoped is the oracle's known-good /
// known-bad probe (docs/fuzzing/sql-tenant-oracle.md, "Red proof"). It runs only under
// KEYORIX_SQLTENANT_ORACLE with the build overlay, calls a storage read that must carry
// a project_id predicate, and fails if the oracle saw it without one. It is green on
// the tree and red when internal/storage/store/local_memberships.go loses the predicate
// (a scratch copy swapped in with the overlay; see sqltenant/redproof.sh).
func TestSQLTenantOracle_ProjectMembershipListIsTenantScoped(t *testing.T) {
	o := sqltenant.Active()
	if o == nil {
		t.Skip("the SQL tenant oracle is off (set KEYORIX_SQLTENANT_ORACLE and build with the overlay)")
	}
	require.NoError(t, i18n.InitializeForTesting())
	defer i18n.ResetForTesting()

	cfg := &config.Config{Storage: config.StorageConfig{Type: "local", Database: config.DatabaseConfig{Path: filepath.Join(t.TempDir(), "probe.db")}}}
	st, err := createStorageClosedAtCleanup(t, cfg)
	require.NoError(t, err)
	require.NotZero(t, o.Report().Connections, "the oracle is on but no connection went through it: the overlay is not applied")

	count := func() int64 {
		var n int64
		for _, h := range o.Report().Hits {
			if h.Type == sqltenant.HitNoPredicate && h.Table == "project_memberships" && h.Kind == sqltenant.KindSelect {
				n += h.Count
			}
		}
		return n
	}
	before := count()
	_, err = st.ListProjectMemberships(context.Background(), 1)
	require.NoError(t, err)
	if after := count(); after != before {
		t.Fatalf("ListProjectMemberships ran without a project_id predicate (%d statement(s)): see the oracle report", after-before)
	}
}
