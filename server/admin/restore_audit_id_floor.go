package admin

import (
	"database/sql"
	"fmt"
	"strings"

	"gorm.io/gorm"
)

// A rollback restore (--allow-rollback) loads an archive whose audit trail
// ends at archiveHead while the host's witness, the anchors or the replaced
// database certify ids up to a higher head. Left alone, the restore's own
// admin.restore_completed and admin.restore_rollback_override rows and the
// server's first writes take the next ids, archiveHead+1 onwards: the lost
// range is then partly occupied, and once a row holds a certified head id
// every reader says "certified head was rewritten" and accept-loss refuses
// (or, before that, measures fewer lost events than were lost). The two
// functions below move the restored audit_events id past the highest known
// head, in the same transaction that loads the archive, so the lost ids stay
// vacant and accept-loss seals exactly them (ADR-129 §5.4).
//
// floor <= 0 (no override) changes nothing. The id never moves backwards.

// raiseSQLiteAuditIDFloor sets the AUTOINCREMENT counter of audit_events in
// the staged SQLite database to at least floor. It fails closed when the
// table is not AUTOINCREMENT, since SQLite then reuses MAX(id)+1 and no
// counter can keep the lost ids vacant.
func raiseSQLiteAuditIDFloor(tx *gorm.DB, floor int64) error {
	if floor <= 0 {
		return nil
	}
	var ddl string
	if err := tx.Raw("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'audit_events'").Row().Scan(&ddl); err != nil {
		return fmt.Errorf("read the restored audit_events table definition: %w", err)
	}
	if !strings.Contains(strings.ToUpper(ddl), "AUTOINCREMENT") {
		return fmt.Errorf("the restored audit_events table has no AUTOINCREMENT id, so the ids of the events this rollback loses "+
			"(through #%d) cannot be kept vacant -- refusing rather than let new rows take them", floor)
	}
	res := tx.Exec("UPDATE sqlite_sequence SET seq = ? WHERE name = 'audit_events' AND seq < ?", floor, floor)
	if res.Error != nil {
		return fmt.Errorf("move the restored audit event id past #%d: %w", floor, res.Error)
	}
	var seq sql.NullInt64
	if err := tx.Raw("SELECT MAX(seq) FROM sqlite_sequence WHERE name = 'audit_events'").Row().Scan(&seq); err != nil {
		return fmt.Errorf("read the restored audit event id counter: %w", err)
	}
	if !seq.Valid {
		if err := tx.Exec("INSERT INTO sqlite_sequence (name, seq) VALUES ('audit_events', ?)", floor).Error; err != nil {
			return fmt.Errorf("move the restored audit event id past #%d: %w", floor, err)
		}
	}
	return nil
}

// raisePostgresAuditIDFloor is raiseSQLiteAuditIDFloor for PostgreSQL: a
// setval floor on the audit_events id sequence, run after
// resyncPostgresSequences inside the load transaction.
func raisePostgresAuditIDFloor(tx *gorm.DB, floor int64) error {
	if floor <= 0 {
		return nil
	}
	var seq sql.NullString
	if err := tx.Raw("SELECT pg_get_serial_sequence('audit_events', 'id')").Row().Scan(&seq); err != nil {
		return fmt.Errorf("find the audit_events id sequence: %w", err)
	}
	if !seq.Valid {
		return fmt.Errorf("the restored audit_events table has no id sequence, so the ids of the events this rollback loses "+
			"(through #%d) cannot be kept vacant -- refusing rather than let new rows take them", floor)
	}
	var last int64
	var called bool
	// #nosec G202 -- seq.String is pg_get_serial_sequence's own schema-qualified, already-quoted name
	if err := tx.Raw("SELECT last_value, is_called FROM "+seq.String).Row().Scan(&last, &called); err != nil { // nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query -- a name returned by pg_get_serial_sequence for audit_events
		return fmt.Errorf("read sequence %s: %w", seq.String, err)
	}
	if called && last >= floor {
		return nil
	}
	if err := tx.Exec("SELECT setval(?::regclass, ?, true)", seq.String, floor).Error; err != nil {
		return fmt.Errorf("move the restored audit event id past #%d: %w", floor, err)
	}
	return nil
}
