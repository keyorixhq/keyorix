package store

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/roundtrip"
	"github.com/keyorixhq/keyorix/internal/identity"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// Equivalence oracle (internal/fuzzutil/roundtrip): the functions that decide
// "is this the same name" must agree on every pair drawn from the Unicode
// corpus. SQLite leg only here; the PostgreSQL leg of the same equalities is
// covered by the dialect tests next to this file.

// ensureProjectNameUnique creates the live-name unique index the factory
// creates, on whichever column the model carries.
func ensureProjectNameUnique(t *testing.T, ls *LocalStorage) {
	t.Helper()
	require.NoError(t, ls.db.AutoMigrate(&models.Project{}))
	col := "LOWER(name)"
	if ls.db.Migrator().HasColumn(&models.Project{}, "name_folded") {
		col = "name_folded"
	}
	require.NoError(t, ls.db.Exec("CREATE UNIQUE INDEX IF NOT EXISTS uniq_projects_name_active ON projects ("+col+
		") WHERE deleted_at IS NULL AND name <> ''").Error)
}

// TestEquivalence_ProjectNameUniquenessLookupAndFold: for a project named a and
// a candidate b, the uniqueness check (create b is refused), the lookup (b
// resolves to a's row) and the identity fold (equal folded keys) must give one
// answer.
func TestEquivalence_ProjectNameUniquenessLookupAndFold(t *testing.T) {
	ctx := context.Background()
	pairs := 0
	for _, seed := range roundtrip.Seeds {
		if _, err := identity.NewFoldedName(seed); err != nil {
			continue
		}
		ls := newFoldSQLiteStore(t)
		ensureProjectNameUnique(t, ls)
		first, err := ls.CreateProject(ctx, &models.Project{Name: seed})
		require.NoError(t, err, seed)

		fold := roundtrip.Relation{Name: "identity fold", Same: func(a, b string) bool {
			na, errA := identity.NewFoldedName(a)
			nb, errB := identity.NewFoldedName(b)
			return errA == nil && errB == nil && na.Folded() == nb.Folded()
		}}
		lookup := roundtrip.Relation{Name: "lookup by name", Same: func(_, b string) bool {
			got, err := ls.GetProjectByName(ctx, b)
			return err == nil && got.ID == first.ID
		}}
		unique := roundtrip.Relation{Name: "uniqueness check", Same: func(_, b string) bool {
			p, err := ls.CreateProject(ctx, &models.Project{Name: b})
			if errors.Is(err, storage.ErrDuplicateProjectName) {
				return true
			}
			require.NoError(t, err, "create %q", b)
			require.NoError(t, ls.db.Delete(&models.Project{}, p.ID).Error) // free the name again
			return false
		}}

		for _, v := range roundtrip.Variants(seed) {
			if _, err := identity.NewFoldedName(v); err != nil {
				continue // outside the identifier grammar core enforces before storage
			}
			pairs++
			if err := roundtrip.EquivalenceAgrees(seed, v, fold, lookup, unique); err != nil {
				t.Error(err)
			}
		}
	}
	require.Greater(t, pairs, 100, "corpus produced too few in-domain pairs")
}

// TestEquivalence_UserSearchAgreesWithSearchFold: a user found by the Go-side
// search fold (substring of the folded username, email or display name) must be
// found by ListUsers{Search}, and only then.
func TestEquivalence_UserSearchAgreesWithSearchFold(t *testing.T) {
	ctx := context.Background()
	pairs := 0
	for _, seed := range roundtrip.Seeds {
		ls := newFoldSQLiteStore(t)
		u := &models.User{Username: seed, Email: "zz@zz.test", DisplayName: "zz", PasswordHash: "x"}
		require.NoError(t, ls.db.Create(u).Error, seed)

		goFold := roundtrip.Relation{Name: "search fold (Go)", Same: func(a, b string) bool {
			q := identity.FoldForSearch(b)
			for _, col := range []string{u.Username, u.Email, u.DisplayName} {
				if strings.Contains(identity.FoldForSearch(col), q) {
					return true
				}
			}
			return false
		}}
		sqlSearch := roundtrip.Relation{Name: "ListUsers search", Same: func(_, b string) bool {
			q := b
			got, _, err := ls.ListUsers(ctx, &storage.UserFilter{Search: &q, PageSize: 100})
			require.NoError(t, err, "search %q", b)
			return len(got) == 1 && got[0].ID == u.ID
		}}
		for _, v := range roundtrip.Variants(seed) {
			pairs++
			if err := roundtrip.EquivalenceAgrees(seed, v, goFold, sqlSearch); err != nil {
				t.Error(err)
			}
		}
	}
	require.Greater(t, pairs, 100)
}
