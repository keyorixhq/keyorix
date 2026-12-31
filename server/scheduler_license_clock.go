package main

import (
	"context"
	"sync"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/license"
	"github.com/keyorixhq/keyorix/server/middleware"
)

// licenseClockTickTimeout bounds one record, so a stalled database cannot hold the job.
const licenseClockTickTimeout = 30 * time.Second

// licenseClockStopTimeout bounds the record on a graceful stop. It stays under
// storageCloseTimeout, which main waits for the schedulers before closing the storage.
const licenseClockStopTimeout = 3 * time.Second

// startLicenseClockScheduler starts the "license_clock" background job: it records the
// licence clock high-water mark (#5820) that wireLicenseGate read at start
// license.ClockMarkFirstRecord after start (so a failed start observation is retried within
// seconds, and a short-lived process still records its uptime), then every
// license.ClockMarkInterval, and once more on a graceful stop (#5970). It runs on every
// replica, without the ADR-039 single-writer lock: the write is a forward-only
// compare-and-set, so replicas cannot lower the mark, and each replica must refresh its own
// in-memory copy anyway.
func startLicenseClockScheduler(ctx context.Context, _ *config.Config, _ *core.KeyorixCore) {
	startLicenseFileScheduler(ctx)
	mark := licenseClockMark.Load()
	if mark == nil {
		return
	}
	runSchedulerAfter(ctx, "license_clock", license.ClockMarkInterval, license.ClockMarkFirstRecord, func() middleware.SchedulerOutcome {
		tickCtx, cancel := context.WithTimeout(ctx, licenseClockTickTimeout)
		defer cancel()
		if err := mark.Observe(tickCtx); err != nil {
			return middleware.SchedulerFailure
		}
		return middleware.SchedulerSuccess
	})
	recordLicenseClockOnStop(ctx, mark)
}

// recordLicenseClockOnStop records the mark once more when ctx is cancelled (a graceful
// stop), so the uptime since the last record is not lost and a restart loop cannot freeze
// the mark (#5970). The goroutine is counted in the scheduler tracking, so main closes the
// storage only after it finished (or storageCloseTimeout passed). A fault is logged by
// Observe; the process is stopping either way.
func recordLicenseClockOnStop(ctx context.Context, mark *license.ClockMark) {
	tracked, _ := ctx.Value(schedulerTrackingKey{}).(*sync.WaitGroup)
	if tracked != nil {
		tracked.Add(1)
	}
	go func() {
		if tracked != nil {
			defer tracked.Done()
		}
		<-ctx.Done()
		stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), licenseClockStopTimeout)
		defer cancel()
		_ = mark.Observe(stopCtx)
	}()
}

// startLicenseFileScheduler starts the "license_file" background job on every replica: every
// license.ClockMarkInterval it re-reads the licence file (licenseFileReloader, F6) and then
// compares this replica's licence with the one recorded in the shared database
// (license.FingerprintKeeper, F7). Neither changes anything but the licence the gate judges.
func startLicenseFileScheduler(ctx context.Context) {
	reloader, fp := licenseFile.Load(), licenseFingerprint.Load()
	if reloader == nil && fp == nil {
		return
	}
	runSchedulerAfter(ctx, "license_file", license.ClockMarkInterval, license.ClockMarkInterval, func() middleware.SchedulerOutcome {
		return licenseFileTick(ctx, reloader, fp)
	})
}

// licenseFileTick is one run of the "license_file" job: the reload first, so the fingerprint
// compared is the licence now in use. Either may be nil.
func licenseFileTick(ctx context.Context, reloader *licenseFileReloader, fp *licenseFingerprintJob) middleware.SchedulerOutcome {
	if reloader != nil {
		reloader.reload()
	}
	if fp == nil {
		return middleware.SchedulerSuccess
	}
	tickCtx, cancel := context.WithTimeout(ctx, licenseClockTickTimeout)
	defer cancel()
	if err := fp.observe(tickCtx); err != nil {
		return middleware.SchedulerFailure
	}
	return middleware.SchedulerSuccess
}
