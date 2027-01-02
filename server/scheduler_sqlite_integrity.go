package main

import (
	"context"
	"errors"
	"log"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/sqlitepath"
	"github.com/keyorixhq/keyorix/internal/storage/sqliteintegrity"
	"github.com/keyorixhq/keyorix/server/middleware"
)

// sqliteIntegrityFirstDelay is how long after start the first periodic check
// runs (or one interval, when that is shorter): never during start-up, when
// the server is busiest and the file is coldest.
const sqliteIntegrityFirstDelay = time.Hour

// startSQLiteIntegrityScheduler starts the "sqlite_integrity" background job:
// every storage.database.integrity_check_interval (weekly by default) it
// checks the SQLite file table by table (sqliteintegrity.CheckTableByTable) on
// its own read-only connection, off the request path. It runs on the SQLite
// backend only and without the ADR-039 single-writer lock: it writes nothing,
// and a SQLite server is one process. Damage is logged, published as
// keyorix_sqlite_integrity_check_last_result and alerted on
// (KeyorixSQLiteIntegrityCheckFailed); the server keeps serving.
func startSQLiteIntegrityScheduler(ctx context.Context, cfg *config.Config, _ *core.KeyorixCore) {
	file, ok := sqliteIntegrityTarget(cfg)
	if !ok {
		return
	}
	interval, err := cfg.Storage.Database.EffectiveSQLiteIntegrityCheckInterval()
	if err != nil {
		// Validate refused this config at boot already; never run unchecked.
		interval = config.DefaultSQLiteIntegrityCheckInterval
	}
	if interval == 0 {
		log.Printf("SQLite integrity check: off (%s is 0); only `keyorix-server admin validate` checks the file", config.SQLiteIntegrityCheckIntervalSettingName)
		return
	}
	first := min(sqliteIntegrityFirstDelay, interval)
	log.Printf("SQLite integrity check: every %s, first in %s (%s)", interval, first, config.SQLiteIntegrityCheckIntervalSettingName)
	runSchedulerAfter(ctx, "sqlite_integrity", interval, first, func() middleware.SchedulerOutcome {
		return runSQLiteIntegrityCheck(ctx, file, sqliteServerIntegrityOptions(), log.Printf)
	})
}

// sqliteServerIntegrityOptions are the options of the check inside the server
// process. It must not pre-read the main file: that opens and closes it outside
// SQLite, which drops the server's own SQLite file locks on it.
func sqliteServerIntegrityOptions() sqliteintegrity.Options {
	return sqliteintegrity.Options{NoPreRead: true}
}

// sqliteIntegrityTarget is the SQLite file the check reads, and false when
// there is none (another backend, or an in-memory database).
func sqliteIntegrityTarget(cfg *config.Config) (string, bool) {
	if t := cfg.Storage.Type; t != "local" && t != "sqlite" {
		return "", false
	}
	file, isRealFile := sqlitepath.DatabaseFile(cfg.Storage.Database.Path)
	return file, isRealFile
}

// runSQLiteIntegrityCheck runs one check, logs it and publishes its metrics.
// A check stopped by shutdown is logged but not published.
func runSQLiteIntegrityCheck(ctx context.Context, file string, opt sqliteintegrity.Options, logf func(string, ...any)) middleware.SchedulerOutcome {
	start := time.Now()
	rep, err := sqliteintegrity.CheckTableByTable(ctx, file, opt)
	if rep.PreRead != "" {
		logf("SQLite integrity check: %s", rep.PreRead)
	}
	switch {
	case err != nil && ctx.Err() != nil:
		logf("SQLite integrity check: stopped by shutdown after %d table(s)", rep.Tables)
		return middleware.SchedulerSkipped
	case errors.Is(err, sqliteintegrity.ErrAlreadyRunning):
		logf("SQLite integrity check: skipped, the previous check has not finished")
		return middleware.SchedulerSkipped
	case err != nil:
		logf("WARNING: SQLite integrity check could not run: %v", err)
		sqliteintegrity.RecordRun(sqliteintegrity.OutcomeError, time.Now(), time.Since(start))
		return middleware.SchedulerFailure
	}
	sqliteintegrity.RecordRun(sqliteintegrity.OutcomeLabel(rep.Outcome), time.Now(), rep.Duration)
	switch rep.Outcome {
	case sqliteintegrity.Passed:
		logf("SQLite integrity check: ok, %d table(s) in %s (slowest: %s, %s)", rep.Tables,
			rep.Duration.Round(time.Millisecond), rep.Slowest, rep.SlowestDuration.Round(time.Millisecond))
		return middleware.SchedulerSuccess
	case sqliteintegrity.GaveUp:
		logf("WARNING: SQLite integrity check gave up after %d table(s) in %s: %s. Not a pass; it runs again at the next interval, or run `keyorix-server admin validate --integrity-only` in a quiet period",
			rep.Tables, rep.Duration.Round(time.Millisecond), rep.Reason)
		return middleware.SchedulerSkipped
	default:
		where := "the file"
		if rep.Table != "" {
			where = "table " + rep.Table
		}
		more := ""
		if rep.Result.More {
			more = " (more lines follow; run `keyorix-server admin validate --integrity-only` for the whole-database check)"
		}
		logf("ERROR: SQLite integrity check FAILED in %s: %s%s. The server keeps running. %s",
			where, strings.Join(rep.Result.Problems, " | "), more, sqliteintegrity.Advice)
		return middleware.SchedulerFailure
	}
}
