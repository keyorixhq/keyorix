package admin

import (
	"database/sql"
	"fmt"
	"sort"
	"strings"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/backupfmt"
)

// A purge removes a project, user, secret or version but keeps the rows that
// name it as history (backupfmt.HistoricalReferences): audit events,
// break-glass activations, review campaigns, a machine identity's home
// project. A restore re-derives each id counter from MAX(id) of the restored
// rows, so when the purged row held the highest id the next row created after
// the restore takes the purged id and inherits that history: a new project
// would own the purged project's machine identity and show its audit trail.
//
// historicalIDFloors closes that: in the load transaction, each parent's id
// counter is raised to at least the largest id any of its historical columns
// still names, so a purged id is never issued again. The counter never moves
// backwards; a floor at or below MAX(id) changes nothing.

// historicalIDFloorExtra lists columns that name a parent without being a
// reference edge or a historical reference, so neither the purge nor restore's
// dangling-reference check sees them, yet a reissued id would silently re-point
// them. personal_access_tokens.project_scope / environment_scope are 0 for
// "no scope", which MAX ignores as a floor.
var historicalIDFloorExtra = []backupfmt.HistoricalReference{
	{Table: "personal_access_tokens", Column: "project_scope", Parent: "projects"},
	{Table: "personal_access_tokens", Column: "environment_scope", Parent: "environments"},
}

// historicalIDFloors returns, per parent table, the largest id that a
// historical column in tx still names (0 when none).
func historicalIDFloors(tx *gorm.DB) (map[string]int64, error) {
	floors := map[string]int64{}
	for _, h := range append(backupfmt.HistoricalReferences(), historicalIDFloorExtra...) {
		var v sql.NullInt64
		// #nosec G202 -- table and column come from the compiled-in backupfmt.HistoricalReferences list, quoted by quoteIdentPG
		q := "SELECT MAX(" + quoteIdentPG(h.Column) + ") FROM " + quoteIdentPG(h.Table)
		if err := tx.Raw(q).Row().Scan(&v); err != nil { // nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query -- compiled-in identifiers, never archive or request content
			return nil, fmt.Errorf("read the largest %s.%s a purge kept: %w", h.Table, h.Column, err)
		}
		if v.Valid && v.Int64 > floors[h.Parent] {
			floors[h.Parent] = v.Int64
		}
	}
	return floors, nil
}

// sortedFloorTables returns the parent tables of floors in a stable order, so
// an error names the same table on every run.
func sortedFloorTables(floors map[string]int64) []string {
	tables := make([]string, 0, len(floors))
	for t := range floors {
		tables = append(tables, t)
	}
	sort.Strings(tables)
	return tables
}

// raiseSQLiteHistoricalIDFloors raises the AUTOINCREMENT counter of every
// parent table in the staged SQLite database to its historical floor. It fails
// closed when a table that needs a floor is not AUTOINCREMENT, since SQLite
// then reuses MAX(id)+1 and no counter can keep the purged ids vacant.
func raiseSQLiteHistoricalIDFloors(tx *gorm.DB) error {
	floors, err := historicalIDFloors(tx)
	if err != nil {
		return err
	}
	for _, table := range sortedFloorTables(floors) {
		floor := floors[table]
		if floor <= 0 {
			continue
		}
		var maxID sql.NullInt64
		// #nosec G202 -- compiled-in parent table name, quoted by quoteIdentPG
		if err := tx.Raw("SELECT MAX(id) FROM " + quoteIdentPG(table)).Row().Scan(&maxID); err != nil { // nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query -- compiled-in identifier
			return fmt.Errorf("read MAX(id) of table %q: %w", table, err)
		}
		if maxID.Int64 >= floor {
			continue // an existing row already holds the counter at or above every kept id
		}
		var ddl string
		if err := tx.Raw("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?", table).Row().Scan(&ddl); err != nil {
			return fmt.Errorf("read the restored %s table definition: %w", table, err)
		}
		if !strings.Contains(strings.ToUpper(ddl), "AUTOINCREMENT") {
			return fmt.Errorf("the restored %s table has no AUTOINCREMENT id, so id #%d, which a purge kept as history, "+
				"would be issued again to a new row -- refusing rather than let it inherit that history", table, floor)
		}
		if err := tx.Exec("UPDATE sqlite_sequence SET seq = ? WHERE name = ? AND seq < ?", floor, table, floor).Error; err != nil {
			return fmt.Errorf("move the restored %s id past #%d: %w", table, floor, err)
		}
		var seq sql.NullInt64
		if err := tx.Raw("SELECT MAX(seq) FROM sqlite_sequence WHERE name = ?", table).Row().Scan(&seq); err != nil {
			return fmt.Errorf("read the restored %s id counter: %w", table, err)
		}
		if !seq.Valid {
			if err := tx.Exec("INSERT INTO sqlite_sequence (name, seq) VALUES (?, ?)", table, floor).Error; err != nil {
				return fmt.Errorf("move the restored %s id past #%d: %w", table, floor, err)
			}
		}
	}
	return nil
}

// raisePostgresHistoricalIDFloors is raiseSQLiteHistoricalIDFloors for
// PostgreSQL: a setval floor on each parent's id sequence, run after
// resyncPostgresSequences inside the load transaction.
func raisePostgresHistoricalIDFloors(tx *gorm.DB) error {
	floors, err := historicalIDFloors(tx)
	if err != nil {
		return err
	}
	for _, table := range sortedFloorTables(floors) {
		floor := floors[table]
		if floor <= 0 {
			continue
		}
		var seq sql.NullString
		if err := tx.Raw("SELECT pg_get_serial_sequence(?, 'id')", table).Row().Scan(&seq); err != nil {
			return fmt.Errorf("find the %s id sequence: %w", table, err)
		}
		if !seq.Valid {
			return fmt.Errorf("the restored %s table has no id sequence, so id #%d, which a purge kept as history, "+
				"cannot be kept vacant -- refusing rather than let a new row inherit that history", table, floor)
		}
		var last int64
		var called bool
		// #nosec G202 -- seq.String is pg_get_serial_sequence's own schema-qualified, already-quoted name
		if err := tx.Raw("SELECT last_value, is_called FROM "+seq.String).Row().Scan(&last, &called); err != nil { // nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query -- a name returned by pg_get_serial_sequence for a compiled-in table
			return fmt.Errorf("read sequence %s: %w", seq.String, err)
		}
		if called && last >= floor {
			continue
		}
		if err := tx.Exec("SELECT setval(?::regclass, ?, true)", seq.String, floor).Error; err != nil {
			return fmt.Errorf("move the restored %s id past #%d: %w", table, floor, err)
		}
	}
	return nil
}
