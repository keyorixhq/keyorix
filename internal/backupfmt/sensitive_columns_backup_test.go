package backupfmt

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"reflect"
	"testing"

	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestSensitiveColumnsSurviveBackupRestore (F18, FABLE-INFOSEC-DATA-1): every
// column in models.SensitiveColumns() is tagged json:"-", and the archive must
// still carry it. The writer reads raw columns (Rows), not the model's JSON, so a
// json:"-" tag must not empty a password hash, a token hash or a ciphertext on
// restore. One row per registered model, each sensitive field set to a value
// unique to it, written, extracted, loaded into a fresh database and read back.
func TestSensitiveColumnsSurviveBackupRestore(t *testing.T) {
	byModel := map[reflect.Type][]string{}
	var tables []any
	for _, c := range models.SensitiveColumns() {
		rt := reflect.TypeOf(c.Model)
		if _, ok := byModel[rt]; !ok {
			tables = append(tables, c.Model)
		}
		byModel[rt] = append(byModel[rt], c.Field)
	}
	open := func(name string) *gorm.DB {
		db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), name)), &gorm.Config{Logger: gormlogger.Discard})
		require.NoError(t, err)
		require.NoError(t, db.AutoMigrate(tables...))
		return db
	}
	sentinel := func(model any, field string) string {
		return fmt.Sprintf("sentinel-%s-%s", reflect.TypeOf(model).Elem().Name(), field)
	}

	src := open("src.db")
	ctx := context.Background()
	for _, m := range tables {
		s, err := parseSchema(m)
		require.NoError(t, err)
		row := reflect.New(reflect.TypeOf(m).Elem())
		for _, f := range s.Fields { // unique values: no unique index collides, no NOT NULL column is empty
			if f.DBName == "" || f.PrimaryKey {
				continue
			}
			switch {
			case f.FieldType.Kind() == reflect.String:
				require.NoError(t, f.Set(ctx, row.Elem(), s.Table+"-"+f.DBName))
			case f.FieldType.Kind() == reflect.Slice && f.FieldType.Elem().Kind() == reflect.Uint8:
				require.NoError(t, f.Set(ctx, row.Elem(), fmt.Appendf(nil, "%q", s.Table+"-"+f.DBName)))
			}
		}
		for _, field := range byModel[reflect.TypeOf(m)] {
			fv := row.Elem().FieldByName(field)
			if fv.Kind() == reflect.String {
				fv.SetString(sentinel(m, field))
			} else {
				fv.SetBytes(fmt.Appendf(nil, "%q", sentinel(m, field))) // valid JSON for models.JSON
			}
		}
		require.NoError(t, src.Create(row.Interface()).Error, "seed %s", s.Table)
	}

	var archive bytes.Buffer
	manifest, err := writeBackupModels(src, tables, 1, "", testManifestKey(), nil, nil, &archive)
	require.NoError(t, err)
	staging := t.TempDir()
	extracted, err := ExtractArchive(&archive, staging, 0, 0)
	require.NoError(t, err)
	require.Equal(t, manifest.Tables, extracted.Tables)
	dst := open("dst.db")
	require.NoError(t, dst.Transaction(func(tx *gorm.DB) error { return LoadArchive(tx, extracted, staging) }))

	for _, c := range models.SensitiveColumns() {
		got := reflect.New(reflect.TypeOf(c.Model).Elem())
		require.NoError(t, dst.Unscoped().First(got.Interface()).Error)
		fv := got.Elem().FieldByName(c.Field)
		want := sentinel(c.Model, c.Field)
		if fv.Kind() == reflect.String {
			require.Equal(t, want, fv.String(), "%T.%s must survive backup and restore", c.Model, c.Field)
		} else {
			require.Equal(t, fmt.Sprintf("%q", want), string(fv.Bytes()), "%T.%s must survive backup and restore", c.Model, c.Field)
		}
	}
}
