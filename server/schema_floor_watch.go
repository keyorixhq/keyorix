package main

// schema_floor_watch.go — ADR-101 amendment (2026-12-25): a running server
// re-reads the schema compatibility floor on a timer and shuts down when a
// newer binary has raised it above this binary's schema epoch. The start-up
// check (checkSchemaEpoch) only covers a server that starts after the raise;
// this covers one that was already running. Per-case database triggers (audit
// hash version 3) stay as defence in depth for the interval this leaves.

import (
	"context"
	"errors"
	"log"
	"time"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	appstorage "github.com/keyorixhq/keyorix/internal/storage"
)

const (
	lostSchemaFloor = "the schema compatibility floor"

	schemaFloorRaisedMsg = "ERROR: %v. Shutting down: new requests are refused from now on, requests in flight get " +
		"the normal shutdown time to finish, and the process exits 1. Replace this server with the newer release; " +
		"restarting this binary is refused (docs/adr-101-schema-epoch-compatibility-floor.md)"
	schemaFloorReadFailedMsg = "WARNING: could not re-read the schema compatibility floor (%d failed check(s) in a row; " +
		"the server keeps running and retries every %s): %v"
	schemaFloorReadRecoveredMsg = "Schema compatibility floor re-read again after %d failed check(s)"
)

// maxSchemaFloorCheckTimeout bounds one floor read, so a hung connection
// delays the next check instead of stopping the watch.
const maxSchemaFloorCheckTimeout = 10 * time.Second

// schemaFloorWatch is the timer loop. check is CheckRunningSchemaFloor bound
// to the server's database; newTicker is the clock (time.NewTicker in
// production, a hand-driven channel in tests).
type schemaFloorWatch struct {
	interval  time.Duration
	check     func(ctx context.Context) error
	newTicker func(d time.Duration) (ticks <-chan time.Time, stop func())
	logf      func(format string, args ...any)
}

func realTicker(d time.Duration) (<-chan time.Time, func()) {
	t := time.NewTicker(d)
	return t.C, t.Stop
}

// startSchemaFloorWatch starts the watch for the server's storage and returns
// a channel that is closed when the floor is found above this binary's epoch
// (or corrupt). A nil channel (never fires) is returned only when the storage
// has no database handle, which the server's own backends always have; that
// case is logged.
func startSchemaFloorWatch(ctx context.Context, cfg *config.Config, coreService *core.KeyorixCore) <-chan struct{} {
	interval, err := cfg.Storage.Database.EffectiveSchemaFloorCheckInterval()
	if err != nil {
		// Validate refused this config at boot already; never run unwatched.
		interval = config.DefaultSchemaFloorCheckInterval
	}
	h, ok := coreService.Storage().(interface{ DB() *gorm.DB })
	if !ok {
		log.Printf("WARNING: the schema compatibility floor is not re-checked while running: storage %T has no database handle", coreService.Storage())
		return nil
	}
	db := h.DB()
	log.Printf("Schema compatibility floor: re-checked every %s while running (%s); this binary's schema epoch is %d",
		interval, config.SchemaFloorCheckIntervalSettingName, appstorage.CurrentSchemaEpoch())
	return schemaFloorWatch{
		interval:  interval,
		check:     func(ctx context.Context) error { return appstorage.CheckRunningSchemaFloor(ctx, db) },
		newTicker: realTicker,
		logf:      log.Printf,
	}.start(ctx)
}

// start runs the loop until ctx is cancelled or the floor is found raised. A
// read failure is logged and retried at the next tick; it never closes the
// channel (an outage of the database is not a reason to believe the floor
// moved, and the presence lock already covers a lost connection).
func (w schemaFloorWatch) start(ctx context.Context) <-chan struct{} {
	raised := make(chan struct{})
	ticks, stop := w.newTicker(w.interval)
	timeout := min(w.interval, maxSchemaFloorCheckTimeout)
	go func() {
		defer stop()
		failures := 0
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticks:
			}
			cctx, cancel := context.WithTimeout(ctx, timeout)
			err := w.check(cctx)
			cancel()
			if ctx.Err() != nil {
				return
			}
			if _, ok := errors.AsType[*appstorage.SchemaFloorRaisedError](err); ok {
				w.logf(schemaFloorRaisedMsg, err)
				close(raised)
				return
			}
			if err != nil {
				failures++
				w.logf(schemaFloorReadFailedMsg, failures, w.interval, err)
				continue
			}
			if failures > 0 {
				w.logf(schemaFloorReadRecoveredMsg, failures)
				failures = 0
			}
		}
	}()
	return raised
}
