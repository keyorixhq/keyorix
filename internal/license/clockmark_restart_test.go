package license

import (
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/pkg/licenseverify"
)

// killedProcess runs one server process on store for life with the wall clock held at
// held (set back at every observation): the start observation, a record every
// ClockMarkInterval, and no record at the end (the process is killed, not stopped).
func killedProcess(t *testing.T, store *memStore, held time.Time, life time.Duration) (*fakeHost, *ClockMark) {
	t.Helper()
	h := &fakeHost{wall: held}
	k := h.keeper(store)
	observe(t, k)
	for h.mono+ClockMarkInterval <= life {
		h.mono += ClockMarkInterval
		h.wall = held
		observe(t, k)
	}
	return h, k
}

// TestClockMark_KilledRestartLoopStillAdvances is #5970: a clock set back below the mark
// and a server killed more often than the old hourly record froze the mark, so the licence
// never degraded. Every process's uptime, less at most one ClockMarkInterval, now reaches
// the stored mark, and the held clock falls more than a day behind it.
func TestClockMark_KilledRestartLoopStillAdvances(t *testing.T) {
	setupLicence(t)
	store := &memStore{}
	store.set(t0)
	const life, cycles = 50 * time.Minute, 60
	held := t0
	for range cycles {
		killedProcess(t, store, held, life)
		held = held.Add(time.Minute) // the reviewer's repro: the held clock creeps one minute per restart
	}
	if got, least := store.stored(t).Sub(t0), cycles*(life-ClockMarkInterval); got < least {
		t.Fatalf("%d killed processes of %s each moved the mark %s, want at least %s", cycles, life, got, least)
	}
	h, k := killedProcess(t, store, held, 0)
	if got := rollback(t, h, k); got != licenseverify.StateExpired {
		t.Fatalf("clock held at %s after %d restarts: a licence expiring at the held clock is %s, want expired (mark %s)", held, cycles, got, k.Mark())
	}
}

// TestClockMark_FastBootClockLeavesNoTrace is #5971: a host clock a few days fast at boot
// (RTC ahead, NTP not yet synced) was recorded at once, and the monotonic credit kept the
// mark that far ahead of real time until an offline reset. It now waits like any jump: if
// NTP corrects the clock, nothing is left behind; if the clock stays fast for
// ClockMarkStartConfirm, it is recorded.
func TestClockMark_FastBootClockLeavesNoTrace(t *testing.T) {
	setupLicence(t)
	const fast = 3 * 24 * time.Hour
	t.Run("corrected by NTP after boot", func(t *testing.T) {
		store := &memStore{}
		store.set(t0)
		real := t0.Add(5 * time.Minute) // a five-minute restart
		h := &fakeHost{wall: real.Add(fast)}
		k := h.keeper(store)
		observe(t, k)
		if got := store.stored(t); got.After(real) {
			t.Fatalf("a boot clock %s fast was recorded at once: stored %s, real time %s", fast, got, real)
		}
		if !strings.Contains(strings.Join(h.logs, "\n"), "ahead of the recorded mark") {
			t.Fatalf("the unconfirmed step must be logged, got %q", h.logs)
		}
		h.advance(2 * time.Minute)
		h.wall = h.wall.Add(-fast) // NTP steps the clock to real time
		observe(t, k)
		for range 30 * 24 {
			h.advance(time.Hour)
			observe(t, k)
		}
		if got := status(h, k); got != licenseverify.StateActive {
			t.Fatalf("thirty days after NTP corrected the boot clock: state %s, want active (mark %s, clock %s)", got, k.Mark(), h.wall)
		}
		if got := store.stored(t); got.After(h.wall) {
			t.Fatalf("the stored mark %s is ahead of the corrected clock %s", got, h.wall)
		}
	})
	t.Run("clock that stays fast for ClockMarkStartConfirm is recorded", func(t *testing.T) {
		store := &memStore{}
		store.set(t0)
		h := &fakeHost{wall: t0.Add(fast)}
		k := h.keeper(store)
		observe(t, k)
		for h.mono < ClockMarkStartConfirm {
			if !store.stored(t).Equal(t0.Add(h.mono)) {
				t.Fatalf("after %s of a fast clock: stored %s, want only the uptime", h.mono, store.stored(t))
			}
			h.advance(ClockMarkInterval)
			observe(t, k)
		}
		if !store.stored(t).Equal(h.wall) {
			t.Fatalf("after %s of a steady fast clock: stored %s, want %s", ClockMarkStartConfirm, store.stored(t), h.wall)
		}
	})
}
