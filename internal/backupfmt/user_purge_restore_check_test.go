package backupfmt

import (
	"context"
	"fmt"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"

	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// insertSeq makes the generated values unique per call: one table can be
// seeded through several columns (a lease names both its project and its config).
var insertSeq int

// insertRowReferencing inserts one zero-valued row of model with column set to
// ref; string and []byte columns get values unique to (table, column, ref) so
// unrelated unique indexes cannot collide.
func insertRowReferencing(t *testing.T, db *gorm.DB, model any, column string, ref uint) uint {
	t.Helper()
	id, err := tryInsertRowReferencing(t, db, model, column, ref)
	require.NoError(t, err, "insert %T.%s", model, column)
	return id
}

// tryInsertRowReferencing is insertRowReferencing returning the insert error
// instead of failing, for a caller that tolerates a unique-index collision.
func tryInsertRowReferencing(t *testing.T, db *gorm.DB, model any, column string, ref uint) (uint, error) {
	t.Helper()
	insertSeq++
	s, err := parseSchema(model)
	require.NoError(t, err)
	row := reflect.New(reflect.TypeOf(model).Elem())
	ctx := context.Background()
	for _, f := range s.Fields {
		if f.DBName == "" || f.PrimaryKey {
			continue
		}
		switch {
		case f.FieldType.Kind() == reflect.String:
			require.NoError(t, f.Set(ctx, row.Elem(), fmt.Sprintf("%s-%s-%d-%d", s.Table, f.DBName, ref, insertSeq)))
		case f.FieldType.Kind() == reflect.Slice && f.FieldType.Elem().Kind() == reflect.Uint8:
			require.NoError(t, f.Set(ctx, row.Elem(), fmt.Appendf(nil, "%s-%s-%d-%d", s.Table, f.DBName, ref, insertSeq)))
		}
	}
	f := s.LookUpField(column)
	require.NotNil(t, f, "%s has no column %s", s.Table, column)
	require.NoError(t, f.Set(ctx, row.Elem(), ref))
	if err := db.Create(row.Interface()).Error; err != nil {
		return 0, err
	}
	if s.PrioritizedPrimaryField == nil {
		return 0, nil // composite key: nothing references the row by id
	}
	id, _ := s.PrioritizedPrimaryField.ValueOf(ctx, row.Elem())
	return uint(reflect.ValueOf(id).Uint()), nil
}

// TestUserPurge_LeavesNoDanglingReference (F1, FABLE-INFOSEC-DATA-1) drives the
// real flow restore depends on: one row in EVERY table that references a user
// (derived from the reference edges, not from the purge's own lists), plus one
// child row of each of those rows, the user purged past its retention window,
// then restore's mandatory CheckDanglingReferences over the whole schema. Before
// the fix the purge left the user's MFA, WebAuthn, password-history and IdP rows
// behind, and nothing classified the audit and log rows that must stay, so the
// check found dangling users references and `admin restore` refused the archive.
func TestUserPurge_LeavesNoDanglingReference(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "userpurge.db")), &gorm.Config{Logger: gormlogger.Discard})
	require.NoError(t, err)
	all := storage.AllModels()
	require.NoError(t, db.AutoMigrate(all...))
	byTable := map[string]any{}
	for _, m := range all {
		s, err := parseSchema(m)
		require.NoError(t, err)
		byTable[s.Table] = m
	}

	gone := &models.User{Username: "gone", Email: "gone@example.com"}
	require.NoError(t, db.Create(gone).Error)

	edges, err := referenceEdges()
	require.NoError(t, err)
	seeded := map[string]uint{} // child table -> id of the row naming the user
	for _, e := range edges {
		if e.ParentTable != "users" {
			continue
		}
		if id := insertRowReferencing(t, db, byTable[e.ChildTable], e.ChildColumn, gone.ID); id != 0 {
			seeded[e.ChildTable] = id
		}
	}
	require.NotEmpty(t, seeded)
	// Rows that hang off a row of the user: they must not be left naming a
	// parent the purge deleted.
	for _, e := range edges {
		if id, ok := seeded[e.ParentTable]; ok && e.ParentTable != e.ChildTable && e.ParentTable != "users" {
			insertRowReferencing(t, db, byTable[e.ChildTable], e.ChildColumn, id)
		}
	}

	require.NoError(t, db.Model(&models.User{}).Where("id = ?", gone.ID).
		Update("deleted_at", time.Now().UTC().AddDate(0, 0, -40)).Error)
	n, err := store.NewLocalStorage(db).PurgeDeletedUsersBefore(context.Background(), time.Now().UTC().AddDate(0, 0, -30))
	require.NoError(t, err)
	require.EqualValues(t, 1, n)

	dangling, err := CheckDanglingReferences(db, all)
	require.NoError(t, err)
	require.Empty(t, dangling, "after a user purge, restore's mandatory check must find nothing dangling")
}
