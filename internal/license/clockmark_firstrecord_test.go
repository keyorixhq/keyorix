package license

import (
	"strings"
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

// TestClockMark_FirstStartWrongClockIsNotRecorded is FABLE-INFOSEC-LICENSE-1 F2 (probe
// E-JUMP-1): on a new install the first observation wrote the host clock at once, so a
// first boot three years fast recorded a mark three years ahead, and after the clock was
// corrected an in-date licence lost its grant. The first record now waits
// ClockMarkStartConfirm, like any other start step past ClockMarkMaxStartStep: a wrong
// first clock that is corrected within that time leaves no trace, and one that holds is
// recorded and logged.
func TestClockMark_FirstStartWrongClockIsNotRecorded(t *testing.T) {
	setupLicence(t)
	fast := t0.Add(3 * 365 * 24 * time.Hour)
	t.Run("corrected within the hold", func(t *testing.T) {
		store := &memStore{}
		h := &fakeHost{wall: fast}
		k := h.keeper(store)
		observe(t, k)
		for h.mono < ClockMarkStartConfirm-ClockMarkInterval {
			h.advance(ClockMarkInterval)
			observe(t, k)
		}
		if store.found {
			t.Fatalf("a first clock held %s: stored %q, want nothing before %s", h.mono, store.val, ClockMarkStartConfirm)
		}
		if !strings.Contains(strings.Join(h.logs, "\n"), "no time is recorded yet") {
			t.Fatalf("the pending first record must be logged, got %q", h.logs)
		}
		// Clock corrected, server restarted: the licence is in date and grants.
		h2 := &fakeHost{wall: t0}
		k2 := h2.keeper(store)
		observe(t, k2)
		if got := status(h2, k2); got != licenseverify.StateActive {
			t.Fatalf("clock corrected and server restarted, licence in date: state %s, want active (mark %s)", got, k2.Mark())
		}
		h2.advance(ClockMarkStartConfirm)
		observe(t, k2)
		if want := t0.Add(ClockMarkStartConfirm); !store.stored(t).Equal(want) {
			t.Fatalf("after %s with the right clock: stored %s, want %s", ClockMarkStartConfirm, store.stored(t), want)
		}
		if got := status(h2, k2); got != licenseverify.StateActive {
			t.Fatalf("after the first record: state %s, want active", got)
		}
	})
	t.Run("held for the hold is recorded", func(t *testing.T) {
		store := &memStore{}
		h := &fakeHost{wall: fast}
		k := h.keeper(store)
		observe(t, k)
		h.advance(ClockMarkStartConfirm)
		observe(t, k)
		if want := fast.Add(ClockMarkStartConfirm); !store.stored(t).Equal(want) {
			t.Fatalf("a first clock that held %s: stored %s, want %s", ClockMarkStartConfirm, store.stored(t), want)
		}
		if !strings.Contains(strings.Join(h.logs, "\n"), "recording "+fmtMark(fast.Add(ClockMarkStartConfirm))+" as the first mark") {
			t.Fatalf("the accepted first record must be logged, got %q", h.logs)
		}
	})
}
