// Package tableprobe answers "does this table exist?" with the error kept.
//
// gorm's Migrator().HasTable returns a bare bool: the SQLite dialect
// (internal/storage/sqlitedialect) and gorm.io/driver/postgres both discard
// the catalog query's error, so a closed, unreadable or failing database reads
// as "table absent". Code that skips a key fence, a sweep or a security check
// when a table is absent must not use it (#5095): an unreadable database then
// passes the check with nothing read. Exists returns that error instead.
//
// A catalog query, rather than reading the table and matching "no such
// table": on PostgreSQL a failed statement aborts the surrounding transaction,
// so callers inside one could not go on after an absent table.
package tableprobe

import (
	"errors"
	"fmt"
	"strings"

	"gorm.io/gorm"
)

// Exists reports whether table (a table name or a gorm model) exists in db's
// current schema. Any error (the catalog query failed, the model does not
// parse, an unsupported dialect) is returned with false; a caller deciding a
// security question treats it as a failure, never as "absent".
func Exists(db *gorm.DB, table any) (bool, error) {
	name, err := tableName(db, table)
	if err != nil {
		return false, err
	}
	var q string
	args := []any{name}
	switch dialect := db.Dialector.Name(); dialect {
	case "sqlite":
		q = "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?"
	case "postgres":
		// The same question gorm's PostgreSQL HasTable asks.
		q = "SELECT count(*) FROM information_schema.tables WHERE table_schema = CURRENT_SCHEMA() AND table_name = ? AND table_type = 'BASE TABLE'"
		if schema, tbl, qualified := strings.Cut(name, "."); qualified {
			q = "SELECT count(*) FROM information_schema.tables WHERE table_schema = ? AND table_name = ? AND table_type = 'BASE TABLE'"
			args = []any{schema, tbl}
		}
	default:
		return false, fmt.Errorf("table probe: unsupported database dialect %q", dialect)
	}
	var count int64
	if err := db.Session(&gorm.Session{NewDB: true}).Raw(q, args...).Scan(&count).Error; err != nil {
		return false, fmt.Errorf("table probe: check for table %s: %w", name, err)
	}
	return count > 0, nil
}

// HasColumn reports whether table (a table name or a gorm model) has a column
// named column (the database column name, not the Go field name) in db's
// current schema. It is Exists for columns: gorm's Migrator().HasColumn and
// HasIndex return a bare bool that reads a failed catalog query as "absent"
// (#5111), so a check that skips a trigger or a step when the column looks
// missing passes with nothing read. Any error is returned with false; a table
// that does not exist is (false, nil).
func HasColumn(db *gorm.DB, table any, column string) (bool, error) {
	name, err := tableName(db, table)
	if err != nil {
		return false, err
	}
	var q string
	args := []any{name, column}
	switch dialect := db.Dialector.Name(); dialect {
	case "sqlite":
		q = "SELECT count(*) FROM pragma_table_info(?) WHERE name = ?"
	case "postgres":
		q = "SELECT count(*) FROM information_schema.columns WHERE table_schema = CURRENT_SCHEMA() AND table_name = ? AND column_name = ?"
		if schema, tbl, qualified := strings.Cut(name, "."); qualified {
			q = "SELECT count(*) FROM information_schema.columns WHERE table_schema = ? AND table_name = ? AND column_name = ?"
			args = []any{schema, tbl, column}
		}
	default:
		return false, fmt.Errorf("table probe: unsupported database dialect %q", dialect)
	}
	var count int64
	if err := db.Session(&gorm.Session{NewDB: true}).Raw(q, args...).Scan(&count).Error; err != nil {
		return false, fmt.Errorf("table probe: check for column %s.%s: %w", name, column, err)
	}
	return count > 0, nil
}

// tableName resolves table (a name or a model) after the checks every probe
// shares: a handle, and a session that really executes.
func tableName(db *gorm.DB, table any) (string, error) {
	if db == nil {
		return "", errors.New("table probe: no database handle")
	}
	if db.DryRun {
		// A dry run executes nothing: the count would read 0, "absent".
		return "", errors.New("table probe: a dry-run session cannot query the catalog")
	}
	if name, ok := table.(string); ok {
		return name, nil
	}
	stmt := &gorm.Statement{DB: db}
	if err := stmt.Parse(table); err != nil {
		return "", fmt.Errorf("table probe: resolve the table of %T: %w", table, err)
	}
	return stmt.Schema.Table, nil
}
