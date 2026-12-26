package license

import (
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/pkg/licenseverify"
)

// stoppedProcess runs one server process on store from real time start for life with an
// honest clock: the start observation, a record every ClockMarkInterval, and the record on
// a graceful stop. It returns the real time at the stop.
func stoppedProcess(t *testing.T, store *memStore, start time.Time, life time.Duration) time.Time {
	t.Helper()
	h := &fakeHost{wall: start}
	k := h.keeper(store)
	observe(t, k)
	for h.mono+ClockMarkInterval <= life {
		h.advance(ClockMarkInterval)
		observe(t, k)
	}
	h.advance(life - h.mono)
	observe(t, k)
	return h.wall
}

// TestClockMark_DailyRestartsDoNotBuildLag is REVIEW-6023-DEEP-1 M1: a start more than
// ClockMarkMaxStartStep past the mark is a jump, and while it waits the mark rises only by
// uptime. With a 24 h confirmation kept in memory, a server down a few hours every day
// never confirmed it, the mark lost every downtime, and a clock set back by that lag was
// never detected. Start steps are now confirmed after ClockMarkStartConfirm of running.
func TestClockMark_DailyRestartsDoNotBuildLag(t *testing.T) {
	setupLicence(t)
	t.Run("20 h up, 4 h down, 30 days, then the clock set back 4 days", func(t *testing.T) {
		store := &memStore{}
		store.set(t0)
		const up, down, days = 20 * time.Hour, 4 * time.Hour, 30
		real := t0
		for range days {
			real = stoppedProcess(t, store, real, up).Add(down)
		}
		if lag := real.Sub(store.stored(t)); lag > down+time.Hour {
			t.Fatalf("after %d daily restarts the mark lags real time by %s, want at most the last downtime (%s)", days, lag, down)
		}
		h := &fakeHost{wall: real.Add(-4 * 24 * time.Hour)}
		k := h.keeper(store)
		observe(t, k)
		for range 10 * 60 {
			h.advance(ClockMarkInterval)
			observe(t, k)
		}
		if got := rollback(t, h, k); got != licenseverify.StateExpired {
			t.Fatalf("clock set back 4 days after %d daily restarts: a licence expiring at the held clock is %s, want expired (mark %s, clock %s)", days, got, k.Mark(), h.wall)
		}
	})
	// The limit ClockMarkStartConfirm leaves open: a server that never runs as long as
	// ClockMarkStartConfirm and is down more than ClockMarkMaxStartStep between lives
	// loses each downtime (its mark still advances by every uptime). The first process
	// that runs ClockMarkStartConfirm clears the whole lag.
	t.Run("50 min up, 90 min down: lag until one process runs an hour", func(t *testing.T) {
		store := &memStore{}
		store.set(t0)
		const up, down, cycles = 50 * time.Minute, 90 * time.Minute, 30
		real := t0
		for range cycles {
			real = stoppedProcess(t, store, real, up).Add(down)
		}
		if got, want := store.stored(t), t0.Add(cycles*up); !got.Equal(want) {
			t.Fatalf("short lives: stored %s, want %s (the summed uptime)", got, want)
		}
		real = stoppedProcess(t, store, real, ClockMarkStartConfirm+time.Minute)
		if lag := real.Sub(store.stored(t)); lag != 0 {
			t.Fatalf("one process of %s left the mark %s behind real time, want 0", ClockMarkStartConfirm+time.Minute, lag)
		}
		h := &fakeHost{wall: real.Add(-2 * 24 * time.Hour)}
		k := h.keeper(store)
		observe(t, k)
		if got := rollback(t, h, k); got != licenseverify.StateExpired {
			t.Fatalf("clock set back 2 days after the lag cleared: a licence expiring at the held clock is %s, want expired (mark %s)", got, k.Mark())
		}
	})
}
