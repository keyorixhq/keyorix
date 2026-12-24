package main

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestStartLicenseClockScheduler_RecordsOnStop is #5970: a graceful stop records the
// uptime since the last record, so restarting the server before its next record does not
// freeze the mark. The clock is behind the mark (set back), so only the monotonic credit
// can move it, and the stop comes before the first scheduled record.
func TestStartLicenseClockScheduler_RecordsOnStop(t *testing.T) {
	ahead := time.Now().UTC().Add(2 * time.Hour)
	store := &clockMarkStore{val: ahead.Format(time.RFC3339Nano), found: true}
	mark := startLicenseClockMark(store)
	require.Equal(t, ahead.Format(time.RFC3339Nano), store.val, "premise: a clock behind the mark records nothing at start")

	prev := licenseClockMark.Swap(mark)
	t.Cleanup(func() { licenseClockMark.Store(prev) })
	var wg sync.WaitGroup
	ctx, cancel := context.WithCancel(withSchedulerTracking(context.Background(), &wg))
	startLicenseClockScheduler(ctx, nil, nil)
	cancel()
	wg.Wait()

	got, err := time.Parse(time.RFC3339Nano, store.val)
	require.NoError(t, err)
	require.True(t, got.After(ahead), "a graceful stop must record the uptime: stored %s, start mark %s", got, ahead)
}
