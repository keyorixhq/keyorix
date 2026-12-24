// audit_hash_version_trigger.go — refuses an audit row without a hash version
// after a row with one (#6027).
//
// Hash version 3 (#5962, schema epoch 15) stamps every append with
// hash_version 3, and verification reads a NULL hash_version row after a
// versioned row as BROKEN (audit_chain_hash_version.go): a writer must not
// downgrade new rows to the encoding that leaves the machine actor outside the
// hash. A binary from before epoch 15 (an N-1 replica during a rolling
// upgrade) omits the column, so each of its appends is such a row, and the
// break cannot be repaired in place. The epoch-15 floor stops that binary from
// starting on an upgraded database; it does not stop one that is already
// running.
//
// A BEFORE INSERT trigger on audit_events, for rows whose hash_version is
// NULL only, raises when the row before it in id order carries a version. The
// older binary's append then fails closed: its INSERT and the transaction
// around it roll back (a mutation with it, AUDIT-MUTATION-TX-1), nothing is
// appended, and the request fails as an audit outage until the replica is
// replaced. A v0.96.x binary audits a change only after committing it, so
// there the change stands and its event is lost and logged
// (docs/upgrading.d/audit-hash-version-3.md; scripts/e2e/mixed_version_test.go
// drives a v0.96.3 replica through both).
//
// Why not refuse every NULL row: rows written before the upgrade keep
// hash_version NULL, and admin restore loads them back with plain INSERTs, in
// id order, into a database this binary migrated (internal/backupfmt). Only
// the row immediately before is read (by primary key, one index probe), so
// such a load stays linear, and a versioned row inserted in the same
// statement before a NULL one is seen (rows processed earlier in a statement
// are visible to a row-level BEFORE trigger). An append path that stamps a
// version (every one in this binary) skips the trigger in its WHEN clause.
//
// Limits: INSERT only (an UPDATE that nulls the column is tampering, which
// verification reports). A NULL row with no row before it (an empty table,
// or one whose rows a purge removed) is let through; the rule needs a
// versioned row before it. Like the other triggers here, an older replica
// that restarts cannot reinstall anything: the floor refuses its start.
//
// PostgreSQL only (SQLite is one process: no older binary appends next to
// this one).
package store

import (
	"fmt"

	"gorm.io/gorm"
)

// AuditHashVersionTrigger is the trigger's name, exported for tests.
const AuditHashVersionTrigger = "trg_audit_events_hash_version"

const auditHashVersionFunc = "keyorix_refuse_unversioned_audit_row"

// postgresAuditHashVersionLockKey serialises concurrent installers. "KEYAHVER".
const postgresAuditHashVersionLockKey = 0x4B455941_48564552

// EnsureAuditHashVersionTrigger installs the trigger on PostgreSQL.
// Idempotent; never drops an existing trigger. A no-op on SQLite and until
// audit_events exists; a catalog read that fails is an error, not "absent"
// (#5111).
func EnsureAuditHashVersionTrigger(db *gorm.DB) error {
	if db.Dialector.Name() != "postgres" {
		return nil
	}
	exists, err := storeTableExists(db, "audit_events")
	if err != nil {
		return fmt.Errorf("audit hash version trigger: %w", err)
	}
	if !exists {
		return nil
	}
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("SELECT pg_advisory_xact_lock(?)", int64(postgresAuditHashVersionLockKey)).Error; err != nil {
			return fmt.Errorf("acquire audit hash version trigger advisory lock: %w", err)
		}
		// The table is named by the trigger's own schema and name, and the
		// comparison by pg_catalog's operator: a session's search_path cannot
		// point the read at another table or operator.
		if err := tx.Exec(`CREATE OR REPLACE FUNCTION ` + auditHashVersionFunc + `() RETURNS trigger
LANGUAGE plpgsql AS $keyorix$
DECLARE
  prev smallint;
BEGIN
  EXECUTE pg_catalog.format('SELECT hash_version FROM %I.%I WHERE id OPERATOR(pg_catalog.<) $1 ORDER BY id DESC LIMIT 1', TG_TABLE_SCHEMA, TG_TABLE_NAME)
    INTO prev USING NEW.id;
  IF prev IS NOT NULL THEN
    RAISE EXCEPTION 'refusing an audit row without hash_version after a row with hash_version %: a Keyorix binary older than this database''s schema (epoch 15) appended it, which would break the audit chain (#6027); replace that replica with an upgraded one', prev
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END;
$keyorix$`).Error; err != nil {
			return fmt.Errorf("failed to create %s(): %w", auditHashVersionFunc, err)
		}
		var state []string
		if err := tx.Raw("SELECT tgenabled::text FROM pg_trigger WHERE NOT tgisinternal AND tgrelid = 'audit_events'::regclass AND tgname = ?",
			AuditHashVersionTrigger).Scan(&state).Error; err != nil {
			return fmt.Errorf("failed to read %s state: %w", AuditHashVersionTrigger, err)
		}
		if len(state) == 0 {
			if err := tx.Exec(`CREATE TRIGGER ` + AuditHashVersionTrigger + `
BEFORE INSERT ON audit_events FOR EACH ROW
WHEN (NEW.hash_version IS NULL)
EXECUTE PROCEDURE ` + auditHashVersionFunc + `()`).Error; err != nil {
				return fmt.Errorf("failed to create %s: %w", AuditHashVersionTrigger, err)
			}
		}
		// ENABLE ALWAYS, and converge an existing trigger left ordinary
		// (pg_restore --disable-triggers), replica-only or disabled.
		if len(state) == 0 || state[0] != "A" {
			if err := tx.Exec(`ALTER TABLE audit_events ENABLE ALWAYS TRIGGER ` + AuditHashVersionTrigger).Error; err != nil {
				return fmt.Errorf("failed to enable %s: %w", AuditHashVersionTrigger, err)
			}
		}
		return nil
	})
}
