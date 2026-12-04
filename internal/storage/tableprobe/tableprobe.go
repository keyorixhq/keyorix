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
	if db == nil {
		return false, errors.New("table probe: no database handle")
	}
	if db.DryRun {
		// A dry run executes nothing: the count would read 0, "absent".
		return false, errors.New("table probe: a dry-run session cannot query the catalog")
	}
	name, ok := table.(string)
	if !ok {
		stmt := &gorm.Statement{DB: db}
		if err := stmt.Parse(table); err != nil {
			return false, fmt.Errorf("table probe: resolve the table of %T: %w", table, err)
		}
		name = stmt.Schema.Table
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
