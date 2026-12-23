// local_rbac_name_fold_test.go — #5909: GetRoleByName is exact (grants, invitations,
// SSO mappings, break-glass and the admin check resolve names with it);
// GetRoleByNameFolded is the read-only display lookup. SQLite always, PostgreSQL when
// KEYORIX_TEST_PG_DSN is set.
package store

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/identity"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
)

func TestGetRoleByNameFolded_ExactStaysExactFoldedIsReadOnly(t *testing.T) {
	dialects := map[string]func(*testing.T) *LocalStorage{
		"sqlite": func(t *testing.T) *LocalStorage {
			db := sqlitetest.OpenWithDialector(t, "rolenamefold_", sqlite.Open, &gorm.Config{})
			require.NoError(t, db.AutoMigrate(&models.Role{}))
			return NewLocalStorage(db)
		},
		"postgres": func(t *testing.T) *LocalStorage {
			ls, _ := pipelinePGStore(t)
			require.NoError(t, ls.db.AutoMigrate(&models.Role{}))
			return ls
		},
	}
	for dialect, open := range dialects {
		t.Run(dialect, func(t *testing.T) {
			ctx := context.Background()
			ls := open(t)
			for _, name := range []string{"admin", "Ärzte Team", "ΑΘΗΝΑ Team"} {
				fn, err := identity.NewFoldedName(name)
				require.NoError(t, err)
				_, err = ls.CreateRole(ctx, fn, "")
				require.NoError(t, err)
			}
			// A fixture row written without name_folded (what many tests do): exact only.
			require.NoError(t, ls.db.Create(&models.Role{Name: "LegacyRow", AssignableScope: models.RoleAssignableAny}).Error)

			for typed, want := range map[string]string{
				"admin": "admin", "Admin": "admin", "ADMIN": "admin",
				"ärzte team": "Ärzte Team", "ÄRZTE TEAM": "Ärzte Team",
				"αθηνα team": "ΑΘΗΝΑ Team", "ΑΘΗΝΑ Team": "ΑΘΗΝΑ Team",
				"LegacyRow": "LegacyRow",
			} {
				got, err := ls.GetRoleByNameFolded(ctx, typed)
				require.NoError(t, err, typed)
				assert.Equal(t, want, got.Name, typed)
			}
			for _, typed := range []string{"legacyrow", "nope", "adm in", ""} {
				_, err := ls.GetRoleByNameFolded(ctx, typed)
				assert.ErrorIs(t, err, storage.ErrRoleNotFound, "%q", typed)
			}

			// The exact lookup, which every grant path uses, never folds.
			got, err := ls.GetRoleByName(ctx, "admin")
			require.NoError(t, err)
			assert.Equal(t, "admin", got.Name)
			for _, typed := range []string{"Admin", "ADMIN", "ärzte team", "αθηνα team"} {
				_, err := ls.GetRoleByName(ctx, typed)
				assert.ErrorIs(t, err, storage.ErrRoleNotFound, "%q", typed)
			}
		})
	}
}
