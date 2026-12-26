package license

import (
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/pkg/licenseverify"
)

// TestClockMark_FastKillLoopStillAdvances is #5970's sharpest case: a server killed every
// 50 seconds with the clock held, which the old schedule (first record after a minute)
// never recorded. The record ClockMarkFirstRecord after start credits each process.
func TestClockMark_FastKillLoopStillAdvances(t *testing.T) {
	setupLicence(t)
	store := &memStore{}
	store.set(t0)
	const life = 50 * time.Second
	cycles := int((ClockMarkJumpConfirm+time.Hour)/ClockMarkFirstRecord) + 1
	for range cycles {
		h := &fakeHost{wall: t0}
		k := h.keeper(store)
		observe(t, k)
		for next := ClockMarkFirstRecord; next <= life; next += ClockMarkInterval {
			h.mono = next
			observe(t, k)
		}
	}
	if got, least := store.stored(t).Sub(t0), time.Duration(cycles)*ClockMarkFirstRecord; got < least {
		t.Fatalf("%d processes killed after %s moved the mark %s, want at least %s", cycles, life, got, least)
	}
	h := &fakeHost{wall: t0}
	k := h.keeper(store)
	observe(t, k)
	if got := rollback(t, h, k); got != licenseverify.StateExpired {
		t.Fatalf("clock held at %s through the kill loop: a licence expiring at the held clock is %s, want expired (mark %s)", t0, got, k.Mark())
	}
}
