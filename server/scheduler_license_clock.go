package main

import (
	"context"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/license"
	"github.com/keyorixhq/keyorix/server/middleware"
)

// startLicenseClockScheduler starts the "license_clock" background job: every
// license.ClockMarkInterval it records the licence clock high-water mark (#5820) that
// wireLicenseGate read at start. It runs on every replica, without the ADR-039 single-writer
// lock: the write is a forward-only compare-and-set, so replicas cannot lower the mark, and
// each replica must refresh its own in-memory copy anyway.
func startLicenseClockScheduler(ctx context.Context, _ *config.Config, _ *core.KeyorixCore) {
	mark := licenseClockMark.Load()
	if mark == nil {
		return
	}
	runSchedulerAfter(ctx, "license_clock", license.ClockMarkInterval, license.ClockMarkInterval, func() middleware.SchedulerOutcome {
		if err := mark.Observe(ctx); err != nil {
			return middleware.SchedulerFailure
		}
		return middleware.SchedulerSuccess
	})
}
