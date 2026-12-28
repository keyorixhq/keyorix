package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"reflect"
	"testing"
	"time"

	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// userPurgeCascadeModels returns the models of every table the user purge
// deletes from. A fixture that purges users must migrate them, as production
// (which migrates every model) does.
func userPurgeCascadeModels() []any {
	var out []any
	for _, c := range UserPurgeIndirectCascades() {
		out = append(out, c.Model)
	}
	for _, c := range UserPurgeCascades() {
		out = append(out, c.Model)
	}
	for _, n := range UserPurgeNullifies() {
		out = append(out, n.Model)
	}
	return out
}

// purgeBackend is one database the purge tests run against.
type purgeBackend struct {
	name string
	db   *gorm.DB
}

// purgeBackends returns an in-memory SQLite database and, when
// KEYORIX_TEST_PG_DSN is set, a fresh PostgreSQL schema, each migrated with
// models. CI runs the PostgreSQL half in the pg-gated job.
func purgeBackends(t *testing.T, all ...any) []purgeBackend {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: gormlogger.Discard})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)
	require.NoError(t, db.AutoMigrate(all...))
	out := []purgeBackend{{"sqlite", db}}

	dsn := os.Getenv("KEYORIX_TEST_PG_DSN")
	if dsn == "" {
		t.Log("KEYORIX_TEST_PG_DSN not set: PostgreSQL half not run")
		return out
	}
	var suffix [6]byte
	_, err = rand.Read(suffix[:])
	require.NoError(t, err)
	schemaName := "purge_refs_" + hex.EncodeToString(suffix[:])
	admin, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: gormlogger.Discard})
	require.NoError(t, err)
	require.NoError(t, admin.Exec("CREATE SCHEMA "+schemaName).Error)
	t.Cleanup(func() {
		_ = admin.Exec("DROP SCHEMA IF EXISTS " + schemaName + " CASCADE").Error
		if a, e := admin.DB(); e == nil {
			_ = a.Close()
		}
	})
	pg := openPGPoolInSchema(t, dsn, schemaName)
	require.NoError(t, pg.AutoMigrate(all...))
	return append(out, purgeBackend{"postgres", pg})
}

// purgeModelTable returns the table name of model.
func purgeModelTable(t *testing.T, db *gorm.DB, model any) string {
	t.Helper()
	stmt := &gorm.Statement{DB: db}
	require.NoError(t, stmt.Parse(model))
	return stmt.Schema.Table
}

// seedRowReferencing inserts one row of model's table whose column holds ref.
// Every other string and []byte column gets a value unique to (column, ref) so
// unique indexes on unrelated columns cannot collide between the rows of two
// users. Returns the new row's id (0 for a composite key).
func seedRowReferencing(t *testing.T, db *gorm.DB, model any, column string, ref uint) uint {
	t.Helper()
	stmt := &gorm.Statement{DB: db}
	require.NoError(t, stmt.Parse(model))
	row := reflect.New(reflect.TypeOf(model).Elem())
	ctx := context.Background()
	for _, f := range stmt.Schema.Fields {
		if f.DBName == "" || f.PrimaryKey {
			continue
		}
		switch f.FieldType.Kind() {
		case reflect.String:
			require.NoError(t, f.Set(ctx, row.Elem(), fmt.Sprintf("%s-%s-%d", stmt.Schema.Table, f.DBName, ref)))
		case reflect.Slice:
			if f.FieldType.Elem().Kind() == reflect.Uint8 {
				require.NoError(t, f.Set(ctx, row.Elem(), fmt.Appendf(nil, "%s-%d", f.DBName, ref)))
			}
		}
	}
	f := stmt.Schema.LookUpField(column)
	require.NotNil(t, f, "%s has no column %s", stmt.Schema.Table, column)
	require.NoError(t, f.Set(ctx, row.Elem(), ref))
	require.NoError(t, db.Create(row.Interface()).Error, "seed %s.%s", stmt.Schema.Table, column)
	if stmt.Schema.PrioritizedPrimaryField == nil {
		return 0 // composite key: nothing references the row by id
	}
	id, _ := stmt.Schema.PrioritizedPrimaryField.ValueOf(ctx, row.Elem())
	return uint(reflect.ValueOf(id).Uint())
}

// TestPurgeDeletedUsersBefore_RemovesEveryUserPurgeCascade (F1,
// FABLE-INFOSEC-DATA-1): for every UserPurgeCascades table, a row of a purged user
// is gone after the purge and the same row of a live user survives; the children
// of a cascaded row (UserPurgeIndirectCascades) go with it. Every
// UserPurgeNullifies column naming the purged user is 0 afterwards, on live and
// soft-deleted rows alike, while the rows themselves and the live user's value
// survive. The seed is derived from the lists, so a new cascade entry is
// exercised without editing this test.
// Runs on SQLite and, with KEYORIX_TEST_PG_DSN, on PostgreSQL.
func TestPurgeDeletedUsersBefore_RemovesEveryUserPurgeCascade(t *testing.T) {
	all := append([]any{&models.User{}, &models.UserRole{}, &models.UserGroup{}, &models.ShareRecord{},
		&models.PersonalAccessToken{}, &models.Session{}, &models.SecretACL{}}, userPurgeCascadeModels()...)
	for _, be := range purgeBackends(t, all...) {
		t.Run(be.name, func(t *testing.T) {
			db := be.db
			ls := NewLocalStorage(db)
			ctx := context.Background()

			gone := &models.User{Username: "gone", Email: "gone@example.com"}
			live := &models.User{Username: "live", Email: "live@example.com"}
			require.NoError(t, db.Create(gone).Error)
			require.NoError(t, db.Create(live).Error)

			parentIDs := map[string]map[uint]uint{} // table -> user id -> seeded row id
			for _, uid := range []uint{gone.ID, live.ID} {
				for _, c := range UserPurgeCascades() {
					id := seedRowReferencing(t, db, c.Model, c.Column, uid)
					if parentIDs[c.Table] == nil {
						parentIDs[c.Table] = map[uint]uint{}
					}
					parentIDs[c.Table][uid] = id
				}
				for _, c := range UserPurgeIndirectCascades() {
					seedRowReferencing(t, db, c.Model, c.Column, parentIDs[c.ParentTable][uid])
				}
			}
			// Nullified columns: one live and one soft-deleted row per user (a
			// soft-deleted secret can be restored, so it must lose the owner too).
			nullRows := map[string]map[uint][]uint{} // table -> user id -> seeded row ids
			for _, uid := range []uint{gone.ID, live.ID} {
				for _, n := range UserPurgeNullifies() {
					table := purgeModelTable(t, db, n.Model)
					if nullRows[table] == nil {
						nullRows[table] = map[uint][]uint{}
					}
					for i := range 2 {
						// seed with a distinct ref so unique columns differ, then point it at uid
						id := seedRowReferencing(t, db, n.Model, n.Column, uid+uint(i)*1000)
						require.NoError(t, db.Table(table).Where("id = ?", id).Update(n.Column, uid).Error)
						if i == 1 && db.Migrator().HasColumn(n.Model, "deleted_at") {
							require.NoError(t, db.Table(table).Where("id = ?", id).
								Update("deleted_at", time.Now().UTC().AddDate(0, 0, -1)).Error)
						}
						nullRows[table][uid] = append(nullRows[table][uid], id)
					}
				}
			}

			require.NoError(t, db.Model(&models.User{}).Where("id = ?", gone.ID).
				Update("deleted_at", time.Now().UTC().AddDate(0, 0, -40)).Error)
			n, err := ls.PurgeDeletedUsersBefore(ctx, time.Now().UTC().AddDate(0, 0, -30))
			require.NoError(t, err)
			require.EqualValues(t, 1, n)

			for _, c := range UserPurgeCascades() {
				require.Zero(t, countPurgeRefRows(t, db, c.Table, c.Column+" = ?", gone.ID),
					"%s.%s: a row of the purged user remains", c.Table, c.Column)
				require.EqualValues(t, 1, countPurgeRefRows(t, db, c.Table, c.Column+" = ?", live.ID),
					"%s.%s: the live user's row must survive", c.Table, c.Column)
			}
			for _, c := range UserPurgeIndirectCascades() {
				require.Zero(t, countPurgeRefRows(t, db, c.Table, c.Column+" = ?", parentIDs[c.ParentTable][gone.ID]),
					"%s.%s: a child of the purged user's %s row remains", c.Table, c.Column, c.ParentTable)
				require.EqualValues(t, 1, countPurgeRefRows(t, db, c.Table, c.Column+" = ?", parentIDs[c.ParentTable][live.ID]),
					"%s.%s: the live user's child row must survive", c.Table, c.Column)
			}
			for _, n := range UserPurgeNullifies() {
				table := purgeModelTable(t, db, n.Model)
				require.Zero(t, countPurgeRefRows(t, db, table, n.Column+" = ?", gone.ID),
					"%s.%s: a row still names the purged user (a reused id would inherit it)", table, n.Column)
				for _, id := range nullRows[table][gone.ID] {
					require.EqualValues(t, 1, countPurgeRefRows(t, db, table, "id = ? AND "+n.Column+" = 0", id),
						"%s.%s: the purged user's row %d must survive with the column cleared to 0", table, n.Column, id)
				}
				require.EqualValues(t, 2, countPurgeRefRows(t, db, table, n.Column+" = ?", live.ID),
					"%s.%s: the live user's rows must keep their value", table, n.Column)
			}
		})
	}
}

// TestPurgeDeletedUsersBefore_CascadeFailureRollsBackThePurge: when one cascade
// statement fails, the whole purge rolls back, so the user is never removed while
// rows that belong to it are left behind.
func TestPurgeDeletedUsersBefore_CascadeFailureRollsBackThePurge(t *testing.T) {
	all := append([]any{&models.User{}, &models.UserRole{}, &models.UserGroup{}, &models.ShareRecord{},
		&models.PersonalAccessToken{}, &models.Session{}, &models.SecretACL{}}, userPurgeCascadeModels()...)
	for _, be := range purgeBackends(t, all...) {
		t.Run(be.name, func(t *testing.T) {
			db := be.db
			ls := NewLocalStorage(db)
			u := &models.User{Username: "gone", Email: "gone@example.com"}
			require.NoError(t, db.Create(u).Error)
			seedRowReferencing(t, db, &models.MFASecret{}, "user_id", u.ID)
			require.NoError(t, db.Model(&models.User{}).Where("id = ?", u.ID).
				Update("deleted_at", time.Now().UTC().AddDate(0, 0, -40)).Error)
			last := UserPurgeCascades()[len(UserPurgeCascades())-1]
			require.NoError(t, db.Migrator().DropTable(last.Model))

			_, err := ls.PurgeDeletedUsersBefore(context.Background(), time.Now().UTC().AddDate(0, 0, -30))
			require.Error(t, err)
			require.EqualValues(t, 1, countPurgeRefRows(t, db, "users", "id = ?", u.ID), "the user must survive a failed purge")
			require.EqualValues(t, 1, countPurgeRefRows(t, db, "mfa_secrets", "user_id = ?", u.ID), "its rows must survive too")
		})
	}
}
