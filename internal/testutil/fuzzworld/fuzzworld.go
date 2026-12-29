// Package fuzzworld is the shared DB-world helper for the repo's stateful,
// DB-touching fuzzers (#1962): a world is built ONCE per testing.F (before
// f.Fuzz) and reused across every iteration, with an explicit per-iteration
// table reset, against SQLite always and PostgreSQL too whenever
// KEYORIX_TEST_PG_DSN is set.
//
// It replaces four near-identical per-package copies that had started to
// drift risk (internal/core, internal/encryption and server/http
// fuzzworld_test.go, plus server/http/concurrent_linearizable_fuzz_test.go's
// own Postgres world). Only the genuinely shared mechanics live here:
//
//   - OpenSQLite: open a SQLite DB with a caller-chosen DSN / pool size —
//     callers differ deliberately (plain ":memory:" vs shared-cache WAL vs a
//     file DSN), so the DSN stays the caller's decision. Closed on tb's cleanup.
//   - OpenPostgres: schema-per-call isolation on the shared server, dropped
//     on cleanup; nil when KEYORIX_TEST_PG_DSN is unset.
//   - Bootstrap: build the schema through the PRODUCTION migration
//     (internal/storage.MigrateExisting), not a bare AutoMigrate, so fixture
//     worlds carry every index/constraint a real deployment has (#1947).
//   - Worlds / World.Reset: the "SQLite + optional Postgres, bootstrapped,
//     reset from an explicit table list" shape two packages use.
//   - PGText: normalise a fuzzer string the harness seeds into a text column
//     (PostgreSQL refuses invalid UTF-8 and NUL; SQLite does not). Setup data
//     only, never a product input; see its doc for what it hides.
//
// Test-only: nothing outside *_test.go files may import this package.
package fuzzworld

import (
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	kxstorage "github.com/keyorixhq/keyorix/internal/storage"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/testutil/pgdsn"
)

// Backend names, used in World.Backend and in failure messages.
const (
	BackendSQLite   = "sqlite"
	BackendPostgres = "postgres"
)

// PGDSNEnv is the environment variable that opts a run into the PostgreSQL
// backend.
const PGDSNEnv = "KEYORIX_TEST_PG_DSN"

// World is a *gorm.DB built once per testing.F and reused across fuzz
// iterations; see Reset for restoring a clean state between iterations.
type World struct {
	Backend string // BackendSQLite or BackendPostgres
	DB      *gorm.DB

	resets    atomic.Int64 // Reset calls so far; paces the periodic PostgreSQL TRUNCATE
	fallbacks atomic.Int64 // PostgreSQL resets that fell back to TRUNCATE after a failed DELETE
}

// pgTruncateEvery is how often a PostgreSQL Reset reclaims table and index
// space with TRUNCATE instead of per-table DELETE (see World.Reset).
const pgTruncateEvery = 512

// ResetFallbacks returns how many PostgreSQL resets of w fell back to
// TRUNCATE ... CASCADE because a per-table DELETE failed (for example an
// unlisted table holding rows that reference a listed one). A caller whose list
// is complete expects 0; the fallback keeps the post-reset state correct, it
// only loses the speed-up.
func (w *World) ResetFallbacks() int64 { return w.fallbacks.Load() }

var pgSchemaSeq atomic.Int64

// OpenSQLite opens dsn with the SQLite dialect. maxOpenConns > 0 caps the
// pool (a plain ":memory:" DSN without cache=shared gives every pooled
// connection its own separate database, so callers relying on one shared DB
// pass 1); 0 leaves the pool at its default. Fails tb on error.
//
// The database is closed when tb ends, after every cleanup registered after
// this call (cleanups run last-in first-out), so a server or core built on it
// and stopped in a later-registered cleanup still has it while it shuts down.
// A caller may close it earlier; closing twice is harmless. An in-memory
// database left open keeps its memory for the life of the process: SQLite's
// memory is not Go heap, so neither the garbage collector nor GOMEMLIMIT
// returns it, and a fuzz worker that opens one per input grows without bound.
func OpenSQLite(tb testing.TB, dsn string, maxOpenConns int) *gorm.DB {
	tb.Helper()
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		tb.Fatalf("open sqlite: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		tb.Fatalf("open sqlite: %v", err)
	}
	// The cleanup holds the *sql.DB only, not db: a caller that closes early
	// (one database per case inside a long test) lets db and its parsed gorm
	// schemas be collected before tb ends.
	tb.Cleanup(func() { _ = sqlDB.Close() })
	if maxOpenConns > 0 {
		sqlDB.SetMaxOpenConns(maxOpenConns)
	}
	return db
}

// OpenPostgres returns nil (not a skip) when KEYORIX_TEST_PG_DSN is unset —
// the caller decides whether that's fine. Otherwise it creates a fresh schema
// named "<schemaPrefix>_<pid>_<seq>" (schemaPrefix keeps different fixtures
// sharing one server apart), drops it again on tb's cleanup, and returns a
// connection whose search_path points at it.
func OpenPostgres(tb testing.TB, schemaPrefix string) *gorm.DB {
	tb.Helper()
	dsn := os.Getenv(PGDSNEnv)
	if dsn == "" {
		return nil
	}
	n := pgSchemaSeq.Add(1)
	schema := fmt.Sprintf("%s_%d_%d", schemaPrefix, os.Getpid(), n)

	admin, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		tb.Fatalf("open postgres (admin): %v", err)
	}
	if err := admin.Exec("DROP SCHEMA IF EXISTS " + schema + " CASCADE").Error; err != nil {
		tb.Fatalf("drop schema %s: %v", schema, err)
	}
	if err := admin.Exec("CREATE SCHEMA " + schema).Error; err != nil {
		tb.Fatalf("create schema %s: %v", schema, err)
	}
	tb.Cleanup(func() {
		_ = admin.Exec("DROP SCHEMA IF EXISTS " + schema + " CASCADE").Error
		if sqlDB, e := admin.DB(); e == nil {
			_ = sqlDB.Close()
		}
	})

	db, err := gorm.Open(postgres.Open(pgdsn.PGSearchPathDSN(dsn, schema)), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		tb.Fatalf("open postgres: %v", err)
	}
	return db
}

// Bootstrap builds db's schema through the production migration path
// (internal/storage.MigrateExisting -> migrateDatabase), the same one every
// real deployment runs, instead of a bare AutoMigrate that silently lacks
// every index/constraint migrateDatabase adds on top of the struct tags
// (#1947). Idempotent. Fails tb on error.
func Bootstrap(tb testing.TB, db *gorm.DB) {
	tb.Helper()
	if err := kxstorage.MigrateExisting(db); err != nil {
		tb.Fatalf("production schema bootstrap: %v", err)
	}
}

// Worlds returns the SQLite world (always, opened on sqliteDSN with
// sqliteMaxOpenConns — see OpenSQLite) plus the PostgreSQL world (when
// KEYORIX_TEST_PG_DSN is set), each with the full production schema (see
// Bootstrap). Callers range over the result, running one pass of the fuzz
// body per world.
func Worlds(tb testing.TB, schemaPrefix, sqliteDSN string, sqliteMaxOpenConns int) []*World {
	tb.Helper()
	sq := &World{Backend: BackendSQLite, DB: OpenSQLite(tb, sqliteDSN, sqliteMaxOpenConns)}
	Bootstrap(tb, sq.DB)
	worlds := []*World{sq}
	if db := OpenPostgres(tb, schemaPrefix); db != nil {
		pg := &World{Backend: BackendPostgres, DB: db}
		Bootstrap(tb, pg.DB)
		worlds = append(worlds, pg)
	} else {
		tb.Logf("%s not set (%s) -- PostgreSQL backend skipped, SQLite only", PGDSNEnv, schemaPrefix)
	}
	return worlds
}

// Reset restores w to an empty-but-migrated state between fuzz iterations,
// cheaply enough to run on every input. tables is an EXPLICIT, hand-named
// list (not derived from the migrated models, so a model added later can't
// silently escape the reset) in dependent-first order, because the per-table
// DELETE does not resolve FK ordering on its own.
//
// PostgreSQL: a per-table DELETE in list order. TRUNCATE costs a new relfile per
// table plus an ACCESS EXCLUSIVE lock round on every listed table, which
// dominated the PostgreSQL leg of a fuzz iteration; DELETE of the handful of
// rows an input leaves behind is far cheaper. Neither statement restarts
// identity sequences, so sequence state after a reset is the same as after the
// TRUNCATE ... CASCADE this replaced. Two differences are handled here:
//   - TRUNCATE ... CASCADE also empties unlisted tables that reference a listed
//     one, while DELETE fails on them (FK violation). On any DELETE error Reset
//     falls back to TRUNCATE ... CASCADE of the whole list (counted, see
//     ResetFallbacks), so the resulting state is the one the old statement gave.
//   - DELETE leaves dead tuples where TRUNCATE leaves none, so every
//     pgTruncateEvery-th reset uses TRUNCATE to reclaim table and index space.
//
// Returns an error rather than taking a testing.TB so callers with no
// *testing.T in scope (e.g. a bare goroutine that reports by panicking) can
// adapt it to their own idiom.
func (w *World) Reset(tables []string) error {
	switch w.Backend {
	case BackendPostgres:
		if n := w.resets.Add(1); n%pgTruncateEvery != 0 {
			if w.pgDeleteAll(tables) == nil {
				return nil
			}
			w.fallbacks.Add(1)
		}
		return w.pgTruncate(tables)
	default:
		for _, tbl := range tables {
			if err := w.DB.Exec("DELETE FROM " + tbl).Error; err != nil { // nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query -- tbl ranges over the same hardcoded, test-file-only table list as the PostgreSQL branch, never external input
				return fmt.Errorf("[sqlite] delete from %s: %w", tbl, err)
			}
		}
	}
	return nil
}

// pgDeleteAll runs DELETE FROM for each table in order and stops at the first error.
func (w *World) pgDeleteAll(tables []string) error {
	for _, tbl := range tables {
		if err := w.DB.Exec("DELETE FROM " + tbl).Error; err != nil { // nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query -- tbl ranges over a hardcoded, test-file-only table list (coreSeqResetTables/secretWorldDBTables/sweepDBTables), never fuzzer/external input
			return err
		}
	}
	return nil
}

func (w *World) pgTruncate(tables []string) error {
	stmt := "TRUNCATE TABLE " + strings.Join(tables, ", ") + " CASCADE" // nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query -- tables is always a hardcoded []string literal from a test file (coreSeqResetTables/secretWorldDBTables/sweepDBTables), never fuzzer/external input; SQL doesn't support parameterizing table identifiers anyway
	if err := w.DB.Exec(stmt).Error; err != nil {
		return fmt.Errorf("[postgres] reset tables %v: %w", tables, err)
	}
	return nil
}
