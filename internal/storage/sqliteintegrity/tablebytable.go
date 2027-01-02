package sqliteintegrity

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

// Defaults for CheckTableByTable, used when an Options field is zero.
const (
	// DefaultPause is the wait between two tables. While a read is open a busy
	// server's WAL cannot be reset; the pause lets the next checkpoint reset it.
	DefaultPause = 2 * time.Second
	// DefaultWALGrowthLimit is how much the -wal file may grow while one table
	// is read before the check gives up. SQLite checkpoints about every 4 MB
	// on its own, so 64 MB means writes have been piling up behind the read
	// for a while. (One whole-database integrity_check inside a busy server
	// grew the WAL to 918 MB.)
	DefaultWALGrowthLimit = 64 << 20
	// DefaultWALPoll is how often the -wal size is looked at during a table.
	DefaultWALPoll = 500 * time.Millisecond
)

// Options tunes CheckTableByTable. The zero value uses the defaults above.
type Options struct {
	Pause          time.Duration
	WALGrowthLimit int64
	WALPoll        time.Duration
	// NoPreRead skips reading the file first. Set it in a process that holds
	// its own SQLite connections to the file, such as the server: PreRead opens
	// and closes the main file outside SQLite, and closing any descriptor of a
	// file drops all of the process's POSIX locks on it, including SQLite's
	// (https://www.sqlite.org/howtocorrupt.html, section 2.2).
	NoPreRead bool

	// walSize reads the size of the -wal file and check runs one table's
	// check; tests replace them.
	walSize func(path string) int64
	check   func(ctx context.Context, db *sql.DB, table string) (Result, error)
}

// Outcome is how a table-by-table check ended.
type Outcome string

const (
	// Passed: every table and its indexes answered "ok".
	Passed Outcome = "passed"
	// Damaged: a table answered with problems, or SQLite refused to read the
	// file as a database. Report.Table and Report.Result say where and what.
	Damaged Outcome = "damaged"
	// GaveUp: the check stopped before the end without finding damage, because
	// the WAL grew past the limit. Report.Reason says why. Not a pass.
	GaveUp Outcome = "gave up"
)

// Report is the result of CheckTableByTable.
type Report struct {
	Outcome Outcome
	// Tables is how many tables were checked to the end.
	Tables int
	// Table is the table that was damaged or being read when the check gave up.
	Table string
	// Result holds SQLite's lines for the damaged table.
	Result Result
	// Reason says why the check gave up.
	Reason string
	// PreRead says what was done about reading the file first.
	PreRead string
	// Slowest is the table whose check took longest, and how long.
	Slowest         string
	SlowestDuration time.Duration
	Duration        time.Duration
}

var errWALLimit = errors.New("WAL growth limit reached")

// ErrAlreadyRunning is returned by CheckTableByTable while another check in
// this process has not finished: two checks never run at once.
var ErrAlreadyRunning = errors.New("an integrity check is already running")

var running sync.Mutex

// Tables lists sqlite_schema followed by every ordinary table of the schema,
// sorted by name. Views and virtual tables have no b-tree of their own.
func Tables(ctx context.Context, db *sql.DB) ([]string, error) {
	rows, err := db.QueryContext(ctx, "SELECT name FROM sqlite_schema WHERE type = 'table' AND sql NOT LIKE 'CREATE VIRTUAL%' ORDER BY name")
	if err != nil {
		return nil, fmt.Errorf("list tables: %w", err)
	}
	defer rows.Close() //nolint:errcheck
	tables := []string{"sqlite_schema"}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("list tables: %w", err)
		}
		tables = append(tables, name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list tables: %w", err)
	}
	return tables, nil
}

func fileSize(path string) int64 {
	st, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return st.Size()
}

// CheckTableByTable checks the SQLite file at path the way a running server
// can afford to: it reads the file first (unless it is larger than free
// memory, or Options.NoPreRead is set), then runs integrity_check(<table>) for sqlite_schema and every
// table, each in its own short read on its own read-only connection, with a
// pause between tables. While a table is read it watches the -wal file and
// gives up when it grows by more than the limit.
//
// What it leaves out, compared with the whole-database integrity_check of
// `admin validate`: pages that belong to nothing (in no b-tree and not on the
// freelist). The freelist itself is walked, by the sqlite_schema step
// (TestTableByTable_WhatThePerTableFormCovers). Like every form of
// integrity_check it finds structural damage, not every changed byte.
//
// It writes nothing. An error is returned only when the check could not run
// (the file cannot be opened, ctx was cancelled, another check is running);
// damage is a Report with Outcome Damaged, never an error.
func CheckTableByTable(ctx context.Context, path string, opt Options) (Report, error) {
	if !running.TryLock() {
		return Report{}, ErrAlreadyRunning
	}
	defer running.Unlock()
	if opt.Pause <= 0 {
		opt.Pause = DefaultPause
	}
	if opt.WALGrowthLimit <= 0 {
		opt.WALGrowthLimit = DefaultWALGrowthLimit
	}
	if opt.WALPoll <= 0 {
		opt.WALPoll = DefaultWALPoll
	}
	if opt.walSize == nil {
		opt.walSize = fileSize
	}
	if opt.check == nil {
		opt.check = Check
	}
	start := time.Now()
	var rep Report
	done := func(o Outcome) (Report, error) {
		rep.Outcome, rep.Duration = o, time.Since(start)
		return rep, nil
	}

	size, err := DatabaseBytes(path)
	if err != nil {
		return rep, fmt.Errorf("integrity check: %w", err)
	}
	if opt.NoPreRead {
		rep.PreRead = "not reading the file first (server process: SQLite file locks)"
	} else {
		var doPreRead bool
		doPreRead, rep.PreRead = PreReadDecision(size)
		if doPreRead {
			if _, err := PreRead(ctx, path); err != nil {
				return rep, fmt.Errorf("integrity check: %w", err)
			}
		}
	}

	db, err := OpenReadOnly(ctx, path)
	if IsCorruptError(err) {
		rep.Result = Result{Problems: []string{err.Error()}}
		return done(Damaged)
	}
	if err != nil {
		return rep, fmt.Errorf("integrity check: %w", err)
	}
	defer db.Close() //nolint:errcheck
	tables, err := Tables(ctx, db)
	if IsCorruptError(err) {
		rep.Table, rep.Result = "sqlite_schema", Result{Problems: []string{err.Error()}}
		return done(Damaged)
	}
	if err != nil {
		return rep, fmt.Errorf("integrity check: %w", err)
	}

	for i, table := range tables {
		if i > 0 {
			t := time.NewTimer(opt.Pause)
			select {
			case <-ctx.Done():
				t.Stop()
				return rep, ctx.Err()
			case <-t.C:
			}
		}
		rep.Table = table
		tableStart := time.Now()
		r, err := checkWatchingWAL(ctx, db, path, table, opt)
		if d := time.Since(tableStart); d > rep.SlowestDuration {
			rep.Slowest, rep.SlowestDuration = table, d
		}
		switch {
		case errors.Is(err, errWALLimit):
			rep.Reason = fmt.Sprintf("the WAL grew by more than %s while table %s was read, and a read that is still open keeps it from being reset",
				FormatBytes(opt.WALGrowthLimit), table)
			return done(GaveUp)
		case IsCorruptError(err):
			rep.Result = Result{Problems: []string{err.Error()}}
			return done(Damaged)
		case err != nil:
			return rep, err
		case !r.OK:
			rep.Result = r
			return done(Damaged)
		}
		rep.Tables++
	}
	rep.Table = ""
	return done(Passed)
}

// checkWatchingWAL runs Check for one table and cancels it with errWALLimit
// when the -wal file grows by more than the limit meanwhile.
func checkWatchingWAL(ctx context.Context, db *sql.DB, path, table string, opt Options) (Result, error) {
	tctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	base := opt.walSize(path + "-wal")
	watching := make(chan struct{})
	go func() {
		defer close(watching)
		tick := time.NewTicker(opt.WALPoll)
		defer tick.Stop()
		for {
			select {
			case <-tctx.Done():
				return
			case <-tick.C:
				if opt.walSize(path+"-wal")-base > opt.WALGrowthLimit {
					cancel(errWALLimit)
					return
				}
			}
		}
	}()
	r, err := opt.check(tctx, db, table)
	cancel(nil)
	<-watching
	if errors.Is(context.Cause(tctx), errWALLimit) {
		return Result{}, errWALLimit
	}
	if err != nil && ctx.Err() != nil {
		return Result{}, ctx.Err()
	}
	return r, err
}
