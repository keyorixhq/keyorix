// role_permission_generation_trigger.go — the database triggers that keep
// system_metadata.role_permissions_generation moving on EVERY write to
// role_permissions and permissions, whoever makes it (#3259).
//
// The role->permission cache (role_permission_cache.go) is validated by that
// generation. Until this file the only thing that bumped it was
// bumpRolePermissionsGenerationTx, i.e. this binary's own write paths. A change
// made directly in the database (an operator's SQL, a script, a data restore
// into a live database) left the generation where it was, so every running
// replica kept answering from its cache: a permission removed from a role that
// way kept authorizing until a restart. The same hole secret_nodes.cache_epoch
// closed with a trigger (secret_node_cache_epoch.go), closed the same way here.
//
// Two halves, both needed:
//
//   - The triggers (this file's installer, called from the migration on every
//     boot) bump the generation inside the writer's own transaction, so the new
//     value becomes visible atomically with the change.
//   - Every statement that READS the generation proves, in the same statement,
//     that the triggers exist and fire for every writer (rolePermGenerationExpr). A
//     database without them (a restore that skipped triggers, a bare AutoMigrate
//     fixture, an operator's DROP/DISABLE) reads the generation as NULL, which
//     every caller treats as "cannot validate": the cache is neither consulted
//     nor filled, and the live join answers. Fail closed, no window.
//
// bumpRolePermissionsGenerationTx stays: with the triggers present it is a
// second, harmless increment (the value only has to change, never by how much);
// it is what keeps an in-app write moving the generation on a database where
// the triggers were removed, even though the cache is bypassed there anyway.
//
// A session running with session_replication_role = replica skips ordinary
// triggers. The PostgreSQL triggers are installed ENABLE ALWAYS so they fire in
// such a session too, and the read-side proof accepts only that state on a
// connection in 'origin' (pgTriggerFiresForEveryWriter, shared with the
// cache-epoch proof). A later ALTER TABLE ... ENABLE TRIGGER (which pg_restore
// --disable-triggers issues on its way out) or ENABLE REPLICA TRIGGER makes the
// proof fail closed until the next migration re-issues ENABLE ALWAYS.
package store

import (
	"fmt"
	"log"
	"strings"
	"sync"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/tableprobe"
)

// Trigger and function names, exported so tests can drop or disable them to
// prove the read-side proof goes red.
const (
	RolePermissionsGenerationTrigger = "trg_role_permissions_generation"
	PermissionsGenerationTrigger     = "trg_permissions_generation"
	rolePermGenerationFunc           = "keyorix_bump_role_permissions_generation"
)

// postgresRolePermGenerationLockKey serialises concurrent installers (CREATE OR
// REPLACE FUNCTION races on the pg_proc tuple, see
// ensurePostgresCacheEpochTrigger). "KEYARPGN", the KEYA-tag convention from
// postgresCacheEpochLockKey.
const postgresRolePermGenerationLockKey = 0x4B455941_5250474E // "KEYARPGN"

// rolePermGenerationTables are the tables whose writes change what
// RoleSetHasPermission answers: the role->permission edges, and the permission
// rows they point at (a rename or delete of a permission changes the join's
// answer just as much).
var rolePermGenerationTables = []struct{ table, trigger string }{
	{"role_permissions", RolePermissionsGenerationTrigger},
	{"permissions", PermissionsGenerationTrigger},
}

// sqliteRolePermGenerationBody is the body of every SQLite trigger: seed the
// row if it is missing (it is created lazily, by the first bump), then
// increment. The same two steps, in the same order, as
// bumpRolePermissionsGenerationTx.
const sqliteRolePermGenerationBody = `
BEGIN
  INSERT OR IGNORE INTO system_metadata (key, value, updated_at) VALUES ('` + rolePermissionsGenerationKey + `', '0', datetime('now'));
  UPDATE system_metadata SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT) WHERE key = '` + rolePermissionsGenerationKey + `';
END`

// sqliteRolePermGenerationOps are the per-row events a SQLite trigger is created
// for. SQLite has no statement-level triggers and no TRUNCATE.
var sqliteRolePermGenerationOps = []string{"INSERT", "UPDATE", "DELETE"}

// sqliteRolePermGenerationTriggerName is the per-event trigger name on SQLite.
func sqliteRolePermGenerationTriggerName(base, op string) string {
	return base + "_" + strings.ToLower(op)
}

// sqliteRolePermGenerationTriggerSQL is the exact CREATE text sqlite_master
// records, compared byte-for-byte for convergence.
func sqliteRolePermGenerationTriggerSQL(table, base, op string) string {
	return "CREATE TRIGGER " + sqliteRolePermGenerationTriggerName(base, op) +
		"\nAFTER " + op + " ON " + table + " FOR EACH ROW" + sqliteRolePermGenerationBody
}

// EnsureRolePermissionsGenerationTriggers installs the triggers on both
// backends. Idempotent, one transaction, and it never drops a trigger that is
// already correct (the lifecycle rule in secret_node_cache_epoch.go: a
// drop-then-create on boot leaves a trigger-less window other replicas serve
// through). A no-op until all three tables exist; a catalog read that fails is
// an error, not "not yet" (#5111).
func EnsureRolePermissionsGenerationTriggers(db *gorm.DB) error {
	for _, tbl := range []string{"role_permissions", "permissions", "system_metadata"} {
		exists, err := storeTableExists(db, tbl)
		if err != nil {
			return fmt.Errorf("role-permission generation triggers: %w", err)
		}
		if !exists {
			return nil
		}
	}
	isPostgres := db.Dialector.Name() == "postgres"
	return db.Transaction(func(tx *gorm.DB) error {
		if isPostgres {
			return ensurePostgresRolePermGenerationTriggers(tx)
		}
		return ensureSQLiteRolePermGenerationTriggers(tx)
	})
}

// postgresRolePermGenerationFuncBody is the PL/pgSQL body of
// rolePermGenerationFunc, exactly as pg_proc.prosrc stores it: the installer
// creates it and the integrity check (role_permission_generation_integrity.go)
// compares the installed function against it, so the two cannot drift.
//
// The table is qualified with the schema of the table that fired
// (TG_TABLE_SCHEMA), not resolved through the writer's search_path: an
// operator's session with a different search_path must still bump THIS
// schema's generation, never another schema's or fail on a missing table.
const postgresRolePermGenerationFuncBody = `
BEGIN
  EXECUTE format('INSERT INTO %I.system_metadata (key, value, updated_at) VALUES ($1, ''0'', now()) ON CONFLICT (key) DO NOTHING', TG_TABLE_SCHEMA)
    USING '` + rolePermissionsGenerationKey + `';
  EXECUTE format('UPDATE %I.system_metadata SET value = CAST(CAST(value AS BIGINT) + 1 AS TEXT) WHERE key = $1', TG_TABLE_SCHEMA)
    USING '` + rolePermissionsGenerationKey + `';
  RETURN NULL;
END;
`

// pgTriggerFuncSearchPath is the search_path pinned on the trigger functions
// this package installs (the generation function here, the cache-epoch
// function in secret_node_cache_epoch.go), as in internal/solewriter: what
// the body's functions and operators resolve to does not depend on the
// writing session's search_path, so a writer whose path puts a schema before
// pg_catalog cannot shadow them, and the integrity check's body comparison
// describes what actually runs. Every relation the bodies touch is already
// qualified (TG_TABLE_SCHEMA, or NEW/OLD).
const pgTriggerFuncSearchPath = "pg_catalog, pg_temp"

// pgTriggerFuncSetClause is the CREATE FUNCTION clause that pins it.
const pgTriggerFuncSetClause = "SET search_path = " + pgTriggerFuncSearchPath

// pgTriggerFuncConfigOK is true, over pg_proc p, when p's per-function
// settings are exactly the pinned search_path and nothing else (never NULL,
// so it scans into a bool).
const pgTriggerFuncConfigOK = "p.proconfig IS NOT DISTINCT FROM ARRAY['search_path=" + pgTriggerFuncSearchPath + "']::pg_catalog.text[]"

// pgRolePermGenerationFuncOK is true, over pg_proc p joined to pg_language l,
// when p is exactly the function this file installs: the body bound to its
// one placeholder (postgresRolePermGenerationFuncBody), plpgsql, the pinned
// search_path and no other per-function setting (ALTER FUNCTION ... SET
// search_path would change what the body's names resolve to), not SECURITY
// DEFINER.
const pgRolePermGenerationFuncOK = "p.proname = '" + rolePermGenerationFunc + "' AND p.pronargs = 0 AND p.prosrc = ? AND l.lanname = 'plpgsql' AND " + pgTriggerFuncConfigOK + " AND NOT p.prosecdef"

// pgRolePermGenerationTriggerDefOK is true, over pg_trigger t, when t has the
// shape this file creates: AFTER, FOR EACH STATEMENT, on INSERT, UPDATE,
// DELETE and TRUNCATE (tgtype 4|8|16|32), no UPDATE OF column list, no WHEN
// clause, no arguments, not a constraint trigger. A trigger of the same name
// re-created with fewer events (AFTER INSERT only) passes the presence proof
// but leaves a DELETE unseen.
const pgRolePermGenerationTriggerDefOK = "t.tgtype = 60 AND t.tgnargs = 0 AND t.tgqual IS NULL AND t.tgconstraint = 0 AND COALESCE(pg_catalog.array_length(t.tgattr::pg_catalog.int2[], 1), 0) = 0"

func ensurePostgresRolePermGenerationTriggers(tx *gorm.DB) error {
	return installPostgresRolePermGenerationTriggers(tx, rolePermGenerationDef)
}

// installPostgresRolePermGenerationTriggers installs d (this release's
// definition, or in tests another release's) unless a newer release's
// definition is already installed (pgTriggerDef.newerThan): an older replica
// booting during a rolling upgrade must not take the fix back (#3717).
func installPostgresRolePermGenerationTriggers(tx *gorm.DB, d *pgTriggerDef) error {
	if err := tx.Exec("SELECT pg_advisory_xact_lock(?)", int64(postgresRolePermGenerationLockKey)).Error; err != nil {
		return fmt.Errorf("acquire role-permission generation trigger advisory lock: %w", err)
	}
	if newer, err := leaveNewerTriggerDef(tx, d, "role-permission generation"); newer || err != nil {
		return err
	}
	// Rewrite the function only when it is missing or differs. A rewrite of a
	// correct function would give its pg_proc row a new xmin on every boot of
	// every replica, which the integrity check reads as tampering and answers
	// with a cache flush on every replica.
	// The catalog reads run under readCatalog: an operator the server's role
	// creates cannot answer for them.
	var current []bool
	if err := readCatalog(tx, func(schema string) error {
		return tx.Raw(`SELECT `+pgRolePermGenerationFuncOK+` FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_language l ON l.oid = p.prolang
WHERE p.proname = '`+d.funcName+`' AND p.pronargs = 0
  AND p.pronamespace = (SELECT n.oid FROM pg_catalog.pg_namespace n WHERE n.nspname = ?)`,
			d.body, schema).Scan(&current).Error
	}); err != nil {
		return fmt.Errorf("failed to read %s() definition: %w", rolePermGenerationFunc, err)
	}
	if len(current) == 0 || !current[0] {
		if len(current) > 0 {
			log.Printf("role-permission generation: replacing a %s() whose definition differs from this release's (an upgrade from an older release, or tampering)", rolePermGenerationFunc)
		}
		if err := tx.Exec(`CREATE OR REPLACE FUNCTION ` + d.funcName + `() RETURNS trigger
LANGUAGE plpgsql ` + pgTriggerFuncSetClause + ` AS $keyorix$` + d.body + `$keyorix$`).Error; err != nil {
			return fmt.Errorf("failed to create %s(): %w", d.funcName, err)
		}
	}
	if err := ensureTriggerDefMarker(tx, d); err != nil {
		return err
	}
	for _, t := range rolePermGenerationTables {
		var state []struct {
			State string
			DefOK bool
		}
		if err := readCatalog(tx, func(schema string) error {
			return tx.Raw(`SELECT t.tgenabled::text AS state, (`+pgRolePermGenerationTriggerDefOK+` AND t.tgfoid = (pg_catalog.quote_ident(?) || '.`+rolePermGenerationFunc+`()')::pg_catalog.regprocedure) AS def_ok
FROM pg_catalog.pg_trigger t WHERE NOT t.tgisinternal AND t.tgrelid = `+catalogRelSQL("?", t.table)+` AND t.tgname = ?`,
				schema, schema, t.trigger).Scan(&state).Error
		}); err != nil {
			return fmt.Errorf("failed to read %s state: %w", t.trigger, err)
		}
		if len(state) > 0 && !state[0].DefOK {
			// Same name, different trigger: replaced inside this transaction, so
			// no other session sees the table without it.
			log.Printf("role-permission generation: re-creating %s on %s, whose definition differs from this release's", t.trigger, t.table)
			if err := tx.Exec("DROP TRIGGER " + t.trigger + " ON " + t.table).Error; err != nil {
				return fmt.Errorf("failed to drop outdated %s: %w", t.trigger, err)
			}
			state = nil
		}
		if len(state) == 0 {
			// Statement-level: one bump per statement, TRUNCATE included.
			if err := tx.Exec("CREATE TRIGGER " + t.trigger + " AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON " + t.table +
				" FOR EACH STATEMENT EXECUTE PROCEDURE " + rolePermGenerationFunc + "()").Error; err != nil {
				return fmt.Errorf("failed to create %s: %w", t.trigger, err)
			}
		}
		if len(state) == 0 || state[0].State != "A" {
			if err := tx.Exec("ALTER TABLE " + t.table + " ENABLE ALWAYS TRIGGER " + t.trigger).Error; err != nil {
				return fmt.Errorf("failed to enable %s: %w", t.trigger, err)
			}
		}
	}
	return nil
}

func ensureSQLiteRolePermGenerationTriggers(tx *gorm.DB) error {
	for _, t := range rolePermGenerationTables {
		for _, op := range sqliteRolePermGenerationOps {
			name := sqliteRolePermGenerationTriggerName(t.trigger, op)
			want := sqliteRolePermGenerationTriggerSQL(t.table, t.trigger, op)
			var rows []string
			if err := tx.Raw("SELECT COALESCE(sql, '') FROM sqlite_master WHERE type = 'trigger' AND name = ?", name).
				Scan(&rows).Error; err != nil {
				return fmt.Errorf("failed to read %s definition: %w", name, err)
			}
			if len(rows) > 0 && rows[0] == want {
				continue
			}
			if len(rows) > 0 {
				if err := tx.Exec("DROP TRIGGER " + name).Error; err != nil {
					return fmt.Errorf("failed to drop outdated %s: %w", name, err)
				}
			}
			if err := tx.Exec(want).Error; err != nil {
				return fmt.Errorf("failed to create %s: %w", name, err)
			}
		}
	}
	return nil
}

// rolePermGenerationExpr is the SELECT-list expression every statement uses to
// read the generation from the joined system_metadata row aliased genAlias:
// the value ("" when the row does not exist yet) when the triggers are present
// and fire for every writer on THIS connection's tables, NULL otherwise. NULL means "cannot
// validate" to every caller. No binds: the names are this file's constants.
func rolePermGenerationExpr(db *gorm.DB, genAlias string) string {
	key := db.Dialector.Name() + "\x00" + genAlias
	if q, ok := rolePermGenerationExprs.Load(key); ok {
		return q.(string)
	}
	q := "CASE WHEN " + rolePermGenerationTriggersPresentExpr(db) + " THEN COALESCE(" + genAlias + ".value, '') END"
	rolePermGenerationExprs.Store(key, q)
	return q
}

// rolePermGenerationExprs holds each dialect's expression once built: it is on
// every machine read's statement, so the per-request cost is a map lookup.
var rolePermGenerationExprs sync.Map // dialect + alias -> string

// rolePermGenerationTriggersPresentExpr is true when every trigger is present
// and, on PostgreSQL, fires for every writer: ENABLE ALWAYS, read on a
// connection in 'origin' (pgTriggerFiresForEveryWriter, the cache-epoch
// proof's condition). 'D', 'R' (fires only in replica sessions) and 'O'
// (skipped by a replica-role writer) all read as untrusted until the next
// migration converges them back to 'A'. tgrelid pins each one to the table
// this connection resolves (the reasons are in
// SecretNodeCacheEpochTriggerPresent).
func rolePermGenerationTriggersPresentExpr(db *gorm.DB) string {
	if db.Dialector.Name() == "postgres" {
		var conds []string
		for _, t := range rolePermGenerationTables {
			conds = append(conds, "(tgrelid = '"+t.table+"'::regclass AND tgname = '"+t.trigger+"')")
		}
		return fmt.Sprintf("(SELECT COUNT(*) FROM pg_trigger WHERE NOT tgisinternal AND %s AND (%s)) = %d",
			pgTriggerFiresForEveryWriter, strings.Join(conds, " OR "), len(rolePermGenerationTables))
	}
	var conds []string
	for _, t := range rolePermGenerationTables {
		for _, op := range sqliteRolePermGenerationOps {
			conds = append(conds, "(name = '"+sqliteRolePermGenerationTriggerName(t.trigger, op)+"' AND tbl_name = '"+t.table+"')")
		}
	}
	return fmt.Sprintf("(SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND (%s)) = %d",
		strings.Join(conds, " OR "), len(rolePermGenerationTables)*len(sqliteRolePermGenerationOps))
}

// RolePermissionsGenerationTriggersPresent reports whether every generation
// trigger exists (and, on PostgreSQL, fires for every writer) on this connection's
// tables: the same proof the read statements carry. Any error reads as false.
func RolePermissionsGenerationTriggersPresent(db *gorm.DB) bool {
	if db == nil {
		return false
	}
	var present int
	if err := db.Raw("SELECT CASE WHEN " + rolePermGenerationTriggersPresentExpr(db) + " THEN 1 ELSE 0 END").Scan(&present).Error; err != nil {
		return false
	}
	return present == 1
}

// storeTableExists is a raw catalog lookup (the Migrator path panics on an
// unusable handle; see secretNodesTableExists). A failed lookup is an error,
// never "absent" (#5111): callers skip a trigger install or an integrity check
// when a table is missing, and an unreadable catalog must not look like that.
func storeTableExists(db *gorm.DB, table string) (bool, error) {
	return tableprobe.Exists(db, table)
}
