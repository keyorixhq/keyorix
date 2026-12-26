package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	appstorage "github.com/keyorixhq/keyorix/internal/storage"
)

// floorWatchHarness drives schemaFloorWatch with a hand-fed ticker and a
// scripted check, so every case is deterministic (no wall clock).
type floorWatchHarness struct {
	ticks   chan time.Time
	stopped chan struct{}
	checked chan struct{}

	mu        sync.Mutex
	result    error
	deadlines []time.Duration
	logs      []string
}

func newFloorWatchHarness() *floorWatchHarness {
	return &floorWatchHarness{ticks: make(chan time.Time), stopped: make(chan struct{}), checked: make(chan struct{}, 64)}
}

func (h *floorWatchHarness) set(err error) { h.mu.Lock(); h.result = err; h.mu.Unlock() }

func (h *floorWatchHarness) logText() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return strings.Join(h.logs, "\n")
}

func (h *floorWatchHarness) start(ctx context.Context, interval time.Duration) <-chan struct{} {
	return schemaFloorWatch{
		interval: interval,
		check: func(ctx context.Context) error {
			h.mu.Lock()
			defer h.mu.Unlock()
			if dl, ok := ctx.Deadline(); ok {
				h.deadlines = append(h.deadlines, time.Until(dl))
			}
			h.checked <- struct{}{}
			return h.result
		},
		newTicker: func(d time.Duration) (<-chan time.Time, func()) {
			if d != interval {
				panic(fmt.Sprintf("ticker interval %s, want %s", d, interval))
			}
			var once sync.Once
			return h.ticks, func() { once.Do(func() { close(h.stopped) }) }
		},
		logf: func(format string, args ...any) {
			h.mu.Lock()
			h.logs = append(h.logs, fmt.Sprintf(format, args...))
			h.mu.Unlock()
		},
	}.start(ctx)
}

// tick delivers one tick and waits until the check it triggers has run.
func (h *floorWatchHarness) tick(t *testing.T) {
	t.Helper()
	select {
	case h.ticks <- time.Now():
	case <-time.After(5 * time.Second):
		t.Fatal("the watch did not take a tick (loop exited?)")
	}
	select {
	case <-h.checked:
	case <-time.After(5 * time.Second):
		t.Fatal("the tick did not run a check")
	}
}

// waitLogged waits for the watch to log want: the loop logs after the check
// returns, so tick returning does not mean the line is written yet.
func (h *floorWatchHarness) waitLogged(t *testing.T, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(h.logText(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("log lacks %q:\n%s", want, h.logText())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func floorChanClosed(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	case <-time.After(200 * time.Millisecond):
		return false
	}
}

func raisedErr(floor, epoch int) error {
	return &appstorage.SchemaFloorRaisedError{Raw: fmt.Sprint(floor), Floor: floor, BinaryEpoch: epoch, RecordedAt: time.Now()}
}

// TestSchemaFloorWatch_RaisedFloorStopsAtNextTick: the floor is raised between
// two ticks; the very next tick closes the channel (so the server stops within
// one interval of the raise) and logs the floor, the epoch and what to do.
func TestSchemaFloorWatch_RaisedFloorStopsAtNextTick(t *testing.T) {
	h := newFloorWatchHarness()
	raised := h.start(t.Context(), 10*time.Second)

	h.tick(t)
	if floorChanClosed(raised) {
		t.Fatal("closed with the floor at the binary's epoch")
	}
	h.set(raisedErr(18, 17))
	h.tick(t)
	if !floorChanClosed(raised) {
		t.Fatal("not closed at the first tick after the floor rose")
	}
	select {
	case <-h.stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("ticker not stopped after the watch ended")
	}
	logs := h.logText()
	for _, want := range []string{"minimum compatible schema epoch of 18", "schema epoch 17", "Shutting down", "exits 1", "restarting this binary is refused"} {
		if !strings.Contains(logs, want) {
			t.Errorf("log lacks %q:\n%s", want, logs)
		}
	}
}

// TestSchemaFloorWatch_CorruptFloorStops: a corrupt floor is reported by the
// storage check as raised (a restart would be refused) and stops the server.
func TestSchemaFloorWatch_CorruptFloorStops(t *testing.T) {
	h := newFloorWatchHarness()
	raised := h.start(t.Context(), time.Second)
	h.set(&appstorage.SchemaFloorRaisedError{Raw: "x", BinaryEpoch: 17, Corrupt: true})
	h.tick(t)
	if !floorChanClosed(raised) {
		t.Fatal("not closed on a corrupt floor")
	}
}

// TestSchemaFloorWatch_ReadFailureKeepsRunning: read failures are logged with
// a running count and retried; they never close the channel. Recovery is
// logged once, and a raise after recovery still stops.
func TestSchemaFloorWatch_ReadFailureKeepsRunning(t *testing.T) {
	h := newFloorWatchHarness()
	raised := h.start(t.Context(), 10*time.Second)

	h.set(fmt.Errorf("could not read the schema compatibility floor: %w", errors.New("connection refused")))
	for range 3 {
		h.tick(t)
	}
	if floorChanClosed(raised) {
		t.Fatal("a read failure closed the channel")
	}
	h.waitLogged(t, "3 failed check(s) in a row; the server keeps running and retries every 10s")
	h.set(nil)
	h.tick(t)
	h.waitLogged(t, "re-read again after 3 failed check(s)")
	h.set(raisedErr(18, 17))
	h.tick(t)
	if !floorChanClosed(raised) {
		t.Fatal("not closed when the floor rose after a recovered read failure")
	}
}

// TestSchemaFloorWatch_FloorAtOrBelowEpochNeverStops: many ticks with the
// floor at or below the epoch (check returns nil) never close the channel and
// log nothing; cancelling the context ends the loop and stops the ticker.
func TestSchemaFloorWatch_FloorAtOrBelowEpochNeverStops(t *testing.T) {
	h := newFloorWatchHarness()
	ctx, cancel := context.WithCancel(context.Background())
	raised := h.start(ctx, 10*time.Second)
	for range 20 {
		h.tick(t)
	}
	if floorChanClosed(raised) {
		t.Fatal("closed although the floor never rose")
	}
	if logs := h.logText(); logs != "" {
		t.Fatalf("logged without cause:\n%s", logs)
	}
	cancel()
	select {
	case <-h.stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("ticker not stopped after the context was cancelled")
	}
	if floorChanClosed(raised) {
		t.Fatal("cancellation must not read as a raised floor")
	}
}

// TestSchemaFloorWatch_CheckTimeoutBounded: each read carries a deadline no
// longer than the interval and never longer than maxSchemaFloorCheckTimeout,
// so a hung connection cannot stop the watch.
func TestSchemaFloorWatch_CheckTimeoutBounded(t *testing.T) {
	for _, tc := range []struct {
		interval, max time.Duration
	}{
		{2 * time.Second, 2 * time.Second},
		{5 * time.Minute, maxSchemaFloorCheckTimeout},
	} {
		h := newFloorWatchHarness()
		ctx, cancel := context.WithCancel(context.Background())
		h.start(ctx, tc.interval)
		h.tick(t)
		cancel()
		h.mu.Lock()
		got := h.deadlines
		h.mu.Unlock()
		if len(got) != 1 || got[0] <= 0 || got[0] > tc.max {
			t.Errorf("interval %s: check deadline %v, want one in (0, %s]", tc.interval, got, tc.max)
		}
	}
}
