package storage

// legacy_service_accounts_drop_test.go — #2541 stage 2 (ADR-113): the boot
// migration drops api_clients and api_tokens, on every upgrade path the
// repository has a real release snapshot for, on SQLite and PostgreSQL:
//
//   - empty tables (every release snapshot): both dropped, the stage-1 marker
//     row deleted, the epoch recorded; a second run is a no-op;
//   - a row in either table: LegacyServiceAccountRowsError with the counts, and
//     the database is exactly as it was (schema and every row);
//   - a run interrupted after the first DROP: both tables are back (one
//     transaction), and the next run drops them.
//
// Table and key names are literals, not the production identifiers, so the
// tests compile against a tree without the step and fail on its absence.

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gorm.io/gorm"
)

// Set from init in legacy_service_accounts_drop_hooks_test.go, the only file
// that names the refusal type and the drop hook, so this file compiles on a
// tree without the step and its tests fail there on behaviour (rows migrate,
// tables stay), not on a compile error.
var (
	legacyDropRefusalCountsFn func(error) (clients, tokens int64, ok bool)
	legacyDropSetHookFn       func(func(table string) error)
)

func legacyDropRefusalCounts(err error) (clients, tokens int64, ok bool) {
	if legacyDropRefusalCountsFn == nil {
		return 0, 0, false
	}
	return legacyDropRefusalCountsFn(err)
}

func legacyDropIsRefusal(err error) bool {
	_, _, ok := legacyDropRefusalCounts(err)
	return ok
}

func legacyDropSetHook(t *testing.T, hook func(table string) error) {
	t.Helper()
	if legacyDropSetHookFn == nil {
		t.Fatal("the migration has no drop step to interrupt (legacyServiceAccountsDropHook)")
	}
	legacyDropSetHookFn(hook)
	t.Cleanup(func() { legacyDropSetHookFn(nil) })
}

// legacyDropDB is one database under test, reopened for every migration the
// way a server restart would.
type legacyDropDB struct {
	ph          string // bind placeholder: "?" or "$1"
	open        func(t *testing.T) *gorm.DB
	raw         func(t *testing.T) *sql.DB
	fingerprint func(t *testing.T) string // schema and data, for "nothing changed"
}

func newSQLiteLegacyDropDB(t *testing.T, src string) *legacyDropDB {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "keyorix.db")
	if src != "fresh" {
		tpl, err := ugLoadTemplate(src)
		if err != nil {
			t.Fatalf("load %s snapshot: %v", src, err)
		}
		if err := os.WriteFile(dbPath, tpl.image, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	open := func(t *testing.T) *gorm.DB {
		t.Helper()
		gdb, err := openSQLiteGorm(sqliteDSN(dbPath))
		if err != nil {
			t.Fatalf("open %s: %v", dbPath, err)
		}
		t.Cleanup(func() {
			if raw, err := gdb.DB(); err == nil {
				_ = raw.Close()
			}
		})
		return gdb
	}
	return &legacyDropDB{
		ph:   "?",
		open: open,
		raw: func(t *testing.T) *sql.DB {
			raw, err := open(t).DB()
			if err != nil {
				t.Fatal(err)
			}
			return raw
		},
		fingerprint: func(t *testing.T) string {
			b, err := ugDumpDB(dbPath)
			if err != nil {
				t.Fatalf("dump %s: %v", dbPath, err)
			}
			return string(b)
		},
	}
}

func newPostgresLegacyDropDB(t *testing.T, base, src string) *legacyDropDB {
	t.Helper()
	_, dsn := pgCreateDatabase(t, base)
	if src != "fresh" {
		tpl, err := pgLoadTemplate(src)
		if err != nil {
			t.Fatalf("load %s pg snapshot: %v", src, err)
		}
		replay := pgOpenRaw(t, dsn)
		if _, err := replay.Exec(strings.ReplaceAll(tpl.script, pgStmtSep, ";\n")); err != nil {
			t.Fatalf("replay %s: %v", src, redactDSN(err))
		}
		_ = replay.Close()
	}
	raw := func(t *testing.T) *sql.DB {
		db := pgOpenRaw(t, dsn)
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	return &legacyDropDB{
		ph:   "$1",
		open: func(t *testing.T) *gorm.DB { return pgOpenGorm(t, dsn) },
		raw:  raw,
		fingerprint: func(t *testing.T) string {
			db := raw(t)
			schema, err := pgReadSchema(db)
			if err != nil {
				t.Fatalf("read schema: %v", redactDSN(err))
			}
			var sb strings.Builder
			fmt.Fprintf(&sb, "%+v\n", *schema)
			for _, table := range []string{"api_clients", "api_tokens", "system_metadata"} {
				var exists bool
				if err := db.QueryRow("SELECT to_regclass($1) IS NOT NULL", table).Scan(&exists); err != nil {
					t.Fatal(err)
				}
				if exists {
					fmt.Fprintf(&sb, "%s:%s\n", table, legacyDropTableRows(t, db, table))
				}
			}
			return sb.String()
		},
	}
}

// legacyDropTableRows renders every row of table, ordered, as text.
func legacyDropTableRows(t *testing.T, db *sql.DB, table string) string {
	t.Helper()
	rows, err := db.Query("SELECT * FROM " + table + " ORDER BY 1")
	if err != nil {
		t.Fatalf("read %s: %v", table, err)
	}
	defer func() { _ = rows.Close() }()
	cols, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&sb, "%v;", vals)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return sb.String()
}

func (d *legacyDropDB) migrate(t *testing.T) error {
	t.Helper()
	return MigrateExisting(d.open(t))
}

func (d *legacyDropDB) hasTable(t *testing.T, table string) bool {
	t.Helper()
	return d.open(t).Migrator().HasTable(table)
}

func (d *legacyDropDB) metadata(t *testing.T, key string) (string, bool) {
	t.Helper()
	var v string
	err := d.raw(t).QueryRow("SELECT value FROM system_metadata WHERE key = "+d.ph, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false
	}
	if err != nil {
		t.Fatalf("read system_metadata %s: %v", key, err)
	}
	return v, true
}

// plantStage1Marker writes the row the stage-1 gate wrote on a database whose
// tables were empty, as the previous main left it.
func (d *legacyDropDB) plantStage1Marker(t *testing.T) {
	t.Helper()
	if _, err := d.raw(t).Exec("INSERT INTO system_metadata (key, value) VALUES ('service_accounts_purge_v1', 'empty')"); err != nil {
		t.Fatalf("plant marker: %v", err)
	}
}

func (d *legacyDropDB) requireDropped(t *testing.T, src string) {
	t.Helper()
	for _, table := range []string{"api_clients", "api_tokens"} {
		if d.hasTable(t, table) {
			t.Fatalf("%s: %s still exists after the migration", src, table)
		}
	}
	if v, ok := d.metadata(t, "service_accounts_purge_v1"); ok {
		t.Fatalf("%s: stale stage-1 marker %q kept", src, v)
	}
	if v, _ := d.metadata(t, "schema_epoch"); v != fmt.Sprint(currentSchemaEpoch) {
		t.Fatalf("%s: schema_epoch = %q after the migration, want %d", src, v, currentSchemaEpoch)
	}
}

// legacyDropUpgradePaths: a fresh install and every release snapshot (each has
// both tables, empty) migrate to a database without them, twice.
func legacyDropUpgradePaths(t *testing.T, newDB func(t *testing.T, src string) *legacyDropDB) {
	for _, src := range append([]string{"fresh"}, ugSources...) {
		t.Run(src, func(t *testing.T) {
			d := newDB(t, src)
			if src != "fresh" {
				if !d.hasTable(t, "api_clients") || !d.hasTable(t, "api_tokens") {
					t.Fatalf("%s snapshot has no legacy tables: the premise of this case is gone", src)
				}
				d.plantStage1Marker(t)
			}
			if err := d.migrate(t); err != nil {
				t.Fatalf("migrate %s: %v", src, redactDSN(err))
			}
			d.requireDropped(t, src)

			before := d.fingerprint(t)
			if err := d.migrate(t); err != nil {
				t.Fatalf("second migrate of %s: %v", src, redactDSN(err))
			}
			d.requireDropped(t, src)
			if after := d.fingerprint(t); after != before {
				t.Fatalf("%s: the second run changed the database (first difference: %s)", src, ugFirstDiff([]byte(before), []byte(after)))
			}
		})
	}
}

// legacyDropRowsRefuse: a row in either table refuses with the counts and
// leaves the database exactly as it was; after the operator deletes the rows
// the next run drops both tables.
func legacyDropRowsRefuse(t *testing.T, newDB func(t *testing.T, src string) *legacyDropDB) {
	inserts := map[string]string{
		"api_clients": "INSERT INTO api_clients (name, client_id, client_secret) VALUES ('legacy', 'legacy-client', 'hash')",
		"api_tokens":  "INSERT INTO api_tokens (client_id, token, scope) VALUES (1, 'legacy-token-hash', 'read')",
	}
	for _, seed := range [][]string{{"api_clients"}, {"api_tokens"}, {"api_clients", "api_tokens"}} {
		t.Run(strings.Join(seed, "+"), func(t *testing.T) {
			d := newDB(t, "v0.96.3")
			d.plantStage1Marker(t)
			for _, table := range seed {
				if _, err := d.raw(t).Exec(inserts[table]); err != nil {
					t.Fatalf("seed %s: %v", table, err)
				}
			}
			before := d.fingerprint(t)

			err := d.migrate(t)
			if err == nil {
				t.Fatalf("migrate with rows in %v succeeded, want a refusal", seed)
			}
			wantClients, wantTokens := int64(0), int64(0)
			for _, table := range seed {
				if table == "api_clients" {
					wantClients = 1
				} else {
					wantTokens = 1
				}
			}
			clients, tokens, ok := legacyDropRefusalCounts(err)
			if !ok {
				t.Fatalf("migrate with rows in %v: err = %v, want *LegacyServiceAccountRowsError", seed, err)
			}
			if clients != wantClients || tokens != wantTokens {
				t.Fatalf("refusal counts = %d/%d, want %d/%d", clients, tokens, wantClients, wantTokens)
			}
			msg := err.Error()
			for _, want := range []string{
				fmt.Sprintf("api_clients: %d rows", wantClients),
				fmt.Sprintf("api_tokens: %d rows", wantTokens),
				"Nothing was changed",
				"DELETE FROM api_tokens; DELETE FROM api_clients;",
			} {
				if !strings.Contains(msg, want) {
					t.Fatalf("refusal does not say %q:\n%s", want, msg)
				}
			}
			if after := d.fingerprint(t); after != before {
				t.Fatalf("the refused migration changed the database (first difference: %s)", ugFirstDiff([]byte(before), []byte(after)))
			}

			// A second boot without the operator's DELETE refuses the same way.
			if err := d.migrate(t); err == nil || !legacyDropIsRefusal(err) {
				t.Fatalf("second migrate with rows: err = %v, want the same refusal", err)
			}

			for _, table := range []string{"api_tokens", "api_clients"} {
				if _, err := d.raw(t).Exec("DELETE FROM " + table); err != nil {
					t.Fatal(err)
				}
			}
			if err := d.migrate(t); err != nil {
				t.Fatalf("migrate after the rows were deleted: %v", redactDSN(err))
			}
			d.requireDropped(t, "v0.96.3")
		})
	}
}

// legacyDropInterrupted: a failure right after the first DROP rolls both back;
// the next run, uninterrupted, drops both.
func legacyDropInterrupted(t *testing.T, newDB func(t *testing.T, src string) *legacyDropDB) {
	d := newDB(t, "v0.96.3")
	d.plantStage1Marker(t)
	errInterrupt := errors.New("interrupted after the first drop")
	var dropped []string
	legacyDropSetHook(t, func(table string) error {
		dropped = append(dropped, table)
		return errInterrupt
	})

	if err := d.migrate(t); !errors.Is(err, errInterrupt) {
		t.Fatalf("interrupted migrate: err = %v, want the injected interruption", err)
	}
	if len(dropped) != 1 {
		t.Fatalf("the hook ran after %v, want exactly one drop before the interruption", dropped)
	}
	for _, table := range []string{"api_clients", "api_tokens"} {
		if !d.hasTable(t, table) {
			t.Fatalf("%s is gone after an interrupted run: the drop is not one transaction", table)
		}
	}
	if _, ok := d.metadata(t, "service_accounts_purge_v1"); !ok {
		t.Fatal("the marker was deleted by an interrupted run")
	}

	legacyDropSetHook(t, nil)
	if err := d.migrate(t); err != nil {
		t.Fatalf("migrate after the interruption: %v", redactDSN(err))
	}
	d.requireDropped(t, "v0.96.3")
}

func sqliteLegacyDropDB(t *testing.T, src string) *legacyDropDB { return newSQLiteLegacyDropDB(t, src) }

func postgresLegacyDropDB(t *testing.T) func(t *testing.T, src string) *legacyDropDB {
	base := pgTestDSN(t) // skips without KEYORIX_TEST_PG_DSN
	return func(t *testing.T, src string) *legacyDropDB { return newPostgresLegacyDropDB(t, base, src) }
}

func TestLegacyServiceAccountsDrop_SQLiteUpgradePaths(t *testing.T) {
	legacyDropUpgradePaths(t, sqliteLegacyDropDB)
}

func TestLegacyServiceAccountsDrop_SQLiteRowsRefuse(t *testing.T) {
	legacyDropRowsRefuse(t, sqliteLegacyDropDB)
}

func TestLegacyServiceAccountsDrop_SQLiteInterrupted(t *testing.T) {
	legacyDropInterrupted(t, sqliteLegacyDropDB)
}

func TestLegacyServiceAccountsDrop_PostgresUpgradePaths(t *testing.T) {
	legacyDropUpgradePaths(t, postgresLegacyDropDB(t))
}

func TestLegacyServiceAccountsDrop_PostgresRowsRefuse(t *testing.T) {
	legacyDropRowsRefuse(t, postgresLegacyDropDB(t))
}

func TestLegacyServiceAccountsDrop_PostgresInterrupted(t *testing.T) {
	legacyDropInterrupted(t, postgresLegacyDropDB(t))
}
