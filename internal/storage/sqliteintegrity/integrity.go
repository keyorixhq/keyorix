// Package sqliteintegrity runs SQLite's own structural check (PRAGMA
// integrity_check) over a keyorix database file, read-only, for `admin
// validate` and the server's periodic check.
//
// What it finds: damage to the file's structure (b-tree pages, cell pointers,
// overflow chains, the freelist, pages that belong to nothing, and indexes that
// disagree with their tables). What it does NOT find: a changed byte inside a
// stored value whose page is otherwise well formed. In a test of 1,000 damaged
// copies, integrity_check noticed every copy with 4 KB or 32 KB of damage but
// only 51 of 187 single flipped bits that changed table data. A clean result is
// therefore "the structure is sound", not "every byte is what was written".
//
// The database is opened with mode=ro and query_only, so the check cannot write
// the main file; SQLite may create the -wal/-shm sidecars beside a WAL-mode
// file, as every reader of a server-owned database does.
package sqliteintegrity

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"modernc.org/sqlite" // the module's only SQLite driver, registered as "sqlite"
)

// MaxReportedProblems is how many problem lines a Result keeps. SQLite stops
// after this many plus one, so a badly damaged file does not produce a report
// the size of the database.
const MaxReportedProblems = 10

// wholeDatabaseQuery asks for MaxReportedProblems+1 lines
// (TestWholeDatabaseQuery_MatchesMaxReportedProblems).
const wholeDatabaseQuery = "PRAGMA integrity_check(11)"

// Advice is what an operator should do after a failed check. It deliberately
// does not suggest VACUUM or REINDEX: both rewrite the file, and on a damaged
// file that can lose what a copy taken first would have kept.
const Advice = `What to do:
  1. Stop writing to this database: stop the Keyorix server and do not run admin commands that write.
  2. Keep a copy of the damaged file together with its -wal and -shm files before changing anything.
  3. Restore from a backup (keyorix-server admin restore); check the backup with admin validate after restoring.
  Do not run VACUUM or REINDEX first: they rewrite the file and can destroy what the copy would have kept.`

// Result is the outcome of one integrity_check run.
type Result struct {
	// OK is true only when SQLite answered with the single row "ok".
	OK bool
	// Problems holds up to MaxReportedProblems lines SQLite reported.
	Problems []string
	// More is true when SQLite reported more problems than Problems holds.
	More bool
}

// readOnlyURI is the mode=ro "file:" URI of the file literally at path, with
// query_only and a busy timeout. The path is percent-escaped: unescaped, "#"
// or "?" ended it early (and dropped mode=ro) and "%41" was decoded, so a
// different file than the one named would be opened.
func readOnlyURI(path string) string {
	escaped := (&url.URL{Path: path}).EscapedPath()
	if strings.HasPrefix(escaped, "//") {
		escaped = "//" + escaped // an empty authority, or SQLite reads one from the path
	}
	q := "mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(10000)&_pragma=mmap_size(0)"
	return (&url.URL{Scheme: "file", Opaque: escaped, RawQuery: q}).String()
}

// OpenReadOnly opens the SQLite file at path read-only on a single
// connection. It fails when the file is missing (mode=ro never creates one).
func OpenReadOnly(ctx context.Context, path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", readOnlyURI(path))
	if err != nil {
		return nil, fmt.Errorf("open %s read-only: %w", path, err)
	}
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("open %s read-only: %w", path, err)
	}
	return db, nil
}

// Check runs PRAGMA integrity_check over the whole database, or over one
// table and its indexes when table is not "". The single-table form never
// looks for pages that belong to nothing, and walks the freelist only for
// table "sqlite_schema"; the whole-database form does both
// (TestTableByTable_WhatThePerTableFormCovers). The whole-database form runs in one read
// transaction, which keeps a busy server's WAL from being reset until it ends.
func Check(ctx context.Context, db *sql.DB, table string) (Result, error) {
	// No SQL is built from the table name: the table-valued form of the pragma
	// takes it as a bound parameter (so a name with a quote in it is checked like
	// any other, and one that does not exist is an error), and the whole-database
	// form is a constant.
	var rows *sql.Rows
	var err error
	if table == "" {
		rows, err = db.QueryContext(ctx, wholeDatabaseQuery)
	} else {
		if strings.ContainsRune(table, 0) {
			return Result{}, fmt.Errorf("integrity_check: unsupported table name %q", table)
		}
		rows, err = db.QueryContext(ctx, "SELECT integrity_check FROM pragma_integrity_check(?)", table)
	}
	if err != nil {
		return Result{}, fmt.Errorf("integrity_check: %w", err)
	}
	defer rows.Close() //nolint:errcheck
	var lines []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return Result{}, fmt.Errorf("integrity_check: %w", err)
		}
		lines = append(lines, line)
	}
	if err := rows.Err(); err != nil {
		return Result{}, fmt.Errorf("integrity_check: %w", err)
	}
	if len(lines) == 1 && lines[0] == "ok" {
		return Result{OK: true}, nil
	}
	if len(lines) == 0 {
		return Result{}, errors.New("integrity_check returned no rows")
	}
	r := Result{Problems: lines}
	if len(lines) > MaxReportedProblems {
		r.Problems, r.More = lines[:MaxReportedProblems], true
	}
	return r, nil
}

// IsCorruptError reports whether err is SQLite telling us the file is not a
// usable database (SQLITE_CORRUPT or SQLITE_NOTADB): damage bad enough that
// integrity_check itself cannot run counts as a failed check, not as "could
// not check".
func IsCorruptError(err error) bool {
	if err == nil {
		return false
	}
	// The driver's error code first: the text of an open error carries the
	// file's path, and a path containing "malformed" must not make a permission
	// or missing-file error look like damage.
	if se, ok := errors.AsType[*sqlite.Error](err); ok {
		code := se.Code() & 0xff // the primary result code
		return code == sqliteCorrupt || code == sqliteNotADB
	}
	s := err.Error()
	return strings.Contains(s, "malformed") || strings.Contains(s, "SQLITE_CORRUPT") ||
		strings.Contains(s, "not a database") || strings.Contains(s, "SQLITE_NOTADB")
}

// SQLite primary result codes (sqlite3.h).
const (
	sqliteCorrupt = 11 // SQLITE_CORRUPT
	sqliteNotADB  = 26 // SQLITE_NOTADB
)
