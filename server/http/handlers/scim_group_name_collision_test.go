package handlers

import (
	"fmt"
	"net/http"
	"os"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	appstorage "github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/pgdsn"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
)

// SCIM-GROUP-OWNERSHIP-3 residual: SCIM acts only on groups it created (#5370, #5363),
// but group names are one namespace. A native group named "eng" still owns the name, so
// a SCIM POST /Groups for "eng" is the documented 409 "uniqueness" (docs/upgrading.d/
// scim-manages-only-its-groups.md: "If it then tries to re-create the group, it gets
// 409 because the name is taken"), not an adoption, a rename or a second group.
//
// The 409 comes from the PRODUCTION partial unique index on groups.name_folded
// (storage.ensureGroupNameIndex), so the world is built by the production storage
// factory on SQLite and, with KEYORIX_TEST_PG_DSN, on Postgres. A hand-made table with
// a hand-made index would not prove the migrated schema carries the constraint.

var scimNameCollisionSchemaSeq atomic.Int64

func scimNameCollisionConfig(t *testing.T, backend string) *config.Config {
	t.Helper()
	switch backend {
	case "sqlite":
		return &config.Config{Storage: config.StorageConfig{Type: "local",
			Database: config.DatabaseConfig{Path: sqlitetest.FactoryPath(t, "kxscimname_")}}}
	case "postgres":
		pgDSN := os.Getenv("KEYORIX_TEST_PG_DSN")
		if pgDSN == "" {
			t.Skip("KEYORIX_TEST_PG_DSN not set")
		}
		schema := fmt.Sprintf("scimname_%d_%d", os.Getpid(), scimNameCollisionSchemaSeq.Add(1))
		admin, err := gorm.Open(postgres.Open(pgDSN), &gorm.Config{Logger: logger.Discard})
		require.NoError(t, err)
		require.NoError(t, admin.Exec("DROP SCHEMA IF EXISTS "+schema+" CASCADE").Error)
		require.NoError(t, admin.Exec("CREATE SCHEMA "+schema).Error)
		if sqlDB, err := admin.DB(); err == nil {
			t.Cleanup(func() { _ = sqlDB.Close() }) // runs after the DROP below
		}
		t.Cleanup(func() { _ = admin.Exec("DROP SCHEMA IF EXISTS " + schema + " CASCADE").Error })
		return &config.Config{Storage: config.StorageConfig{Type: "postgres",
			Database: config.DatabaseConfig{DSN: pgdsn.PGSearchPathDSN(pgDSN, schema)}}}
	}
	t.Fatalf("unknown backend %q", backend)
	return nil
}

func TestSCIM_GroupNameOfNativeGroup_Is409AndNativeUntouched(t *testing.T) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			require.NoError(t, i18n.InitializeForTesting())
			t.Cleanup(i18n.ResetForTesting)
			st, err := appstorage.NewStorageFactory().CreateStorage(scimNameCollisionConfig(t, backend))
			require.NoError(t, err)
			ls, ok := st.(*store.LocalStorage)
			require.True(t, ok, "%T", st)
			t.Cleanup(func() { _ = ls.Close() })
			db := ls.DB()
			h := NewSCIMHandler(core.NewKeyorixCore(st))

			// A native group with a member, as an admin would have made it.
			u := &models.User{Username: "nativeuser", UsernameFolded: "nativeuser", Email: "nativeuser@corp.com",
				EmailFolded: "nativeuser@corp.com", DisplayName: "Native", IsActive: true, AccountState: "active"}
			require.NoError(t, db.Create(u).Error)
			native := &models.Group{Name: "Eng", NameFolded: "eng", Description: "owned by admins"}
			require.NoError(t, db.Create(native).Error)
			require.NoError(t, db.Exec("INSERT INTO user_groups (user_id, group_id) VALUES (?, ?)", u.ID, native.ID).Error)
			require.False(t, native.SCIMManaged, "premise: the group is native")
			// The unique index is the mechanism under test: fail loudly if the migrated
			// schema does not carry it, instead of passing on a handler-only check.
			// The refusal must be the uniqueness violation itself (SQLite "UNIQUE constraint
			// failed", PostgreSQL "duplicate key"): any other failure of this insert (a
			// NOT NULL column added later, a renamed column) would pass a bare Error check.
			dupErr := db.Exec("INSERT INTO groups (name, name_folded, description, created_at, updated_at) VALUES ('ENG2', 'eng', '', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)").Error
			require.Error(t, dupErr, "premise: the production unique index on groups.name_folded refuses a second live group of this folded name")
			require.Regexp(t, `(?i)unique|duplicate key`, dupErr.Error(),
				"premise: the insert must fail on the folded-name uniqueness, not on some other constraint")

			snapshot := func() (g models.Group, members int64, groups int64) {
				require.NoError(t, db.Unscoped().First(&g, native.ID).Error)
				require.NoError(t, db.Model(&models.UserGroup{}).Where("group_id = ?", native.ID).Count(&members).Error)
				require.NoError(t, db.Unscoped().Model(&models.Group{}).Count(&groups).Error)
				return g, members, groups
			}
			before, membersBefore, groupsBefore := snapshot()
			require.EqualValues(t, 1, groupsBefore)

			for _, name := range []string{"Eng", "eng", "ENG"} {
				t.Run("create "+name, func(t *testing.T) {
					w := scimGroupDo(h.CreateGroup, http.MethodPost, "", `{"displayName":"`+name+`"}`)
					body := assertSCIMErrorBody(t, w, http.StatusConflict)
					assert.Equal(t, "uniqueness", body["scimType"])

					after, membersAfter, groupsAfter := snapshot()
					assert.Equal(t, before.Name, after.Name, "the native group keeps its name")
					assert.Equal(t, before.Description, after.Description)
					assert.False(t, after.DeletedAt.Valid, "the native group is not deleted")
					assert.False(t, after.SCIMManaged, "the native group is not adopted by SCIM")
					assert.Equal(t, membersBefore, membersAfter, "the native group keeps its members")
					assert.Equal(t, groupsBefore, groupsAfter, "no second group was created")
				})
			}

			// The same 409 for a SCIM-managed group renamed onto the native name, and the
			// SCIM group keeps its own name.
			mine := provisionGroup(t, h, "Mine")
			for _, op := range []string{"PUT", "PATCH"} {
				t.Run("rename onto "+op, func(t *testing.T) {
					var w = scimGroupDo(h.ReplaceGroup, http.MethodPut, mine, `{"displayName":"Eng"}`)
					if op == "PATCH" {
						w = scimGroupDo(h.PatchGroup, http.MethodPatch, mine,
							`{"Operations":[{"op":"replace","path":"displayName","value":"Eng"}]}`)
					}
					body := assertSCIMErrorBody(t, w, http.StatusConflict)
					assert.Equal(t, "uniqueness", body["scimType"])
					name, live, _ := scimGroupState(t, db, mine)
					assert.Equal(t, "Mine", name)
					assert.True(t, live)

					after, membersAfter, _ := snapshot()
					assert.Equal(t, before.Name, after.Name)
					assert.False(t, after.SCIMManaged)
					assert.Equal(t, membersBefore, membersAfter)
				})
			}

			// SCIM-GROUP-OWNERSHIP-3 residual: the 409 for a native group's name has the
			// documented detail and is byte-identical to the one for a SCIM-managed group's
			// name, so the response does not tell the IdP which kind of group owns the name.
			// Mutation check: a handler that answers a native name with another status,
			// scimType or text turns one of these red.
			t.Run("409 for a native name is byte-identical to the 409 for a SCIM-managed name", func(t *testing.T) {
				const wantDetail = "a group with this name already exists"
				createBody := func(name string) string {
					w := scimGroupDo(h.CreateGroup, http.MethodPost, "", `{"displayName":"`+name+`"}`)
					body := assertSCIMErrorBody(t, w, http.StatusConflict)
					assert.Equal(t, wantDetail, body["detail"])
					return w.Body.String()
				}
				assert.Equal(t, createBody("Mine"), createBody("Eng"), "create: native and SCIM-managed owners answer the same bytes")

				other := provisionGroup(t, h, "Other")
				renameBody := func(name string) string {
					w := scimGroupDo(h.ReplaceGroup, http.MethodPut, other, `{"displayName":"`+name+`"}`)
					body := assertSCIMErrorBody(t, w, http.StatusConflict)
					assert.Equal(t, wantDetail, body["detail"])
					return w.Body.String()
				}
				assert.Equal(t, renameBody("Mine"), renameBody("Eng"), "rename: native and SCIM-managed owners answer the same bytes")

				name, live, _ := scimGroupState(t, db, other)
				assert.Equal(t, "Other", name, "the renamed group keeps its own name")
				assert.True(t, live)
				after, membersAfter, groupsAfter := snapshot()
				assert.Equal(t, before.Name, after.Name)
				assert.False(t, after.SCIMManaged)
				assert.Equal(t, membersBefore, membersAfter)
				assert.EqualValues(t, 3, groupsAfter, "native Eng, Mine and Other: no group was created by the refused calls")
			})
		})
	}
}
