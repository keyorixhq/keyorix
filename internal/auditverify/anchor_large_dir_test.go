package auditverify_test

// ANCHOR-TAILS-L6 review (MEDIUM-1): the server never prunes the anchor
// directory, so it only grows, and a full read of a large directory on a
// slow mount can take longer than the per-operation bound while every file
// still answers. The bound applies to a read that stops making progress (a
// hung mount), not to one that is merely long; a whole read that keeps
// making progress has a ceiling of 30 bounds.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/core/ports"
)

// largeDirFiles is how many entries the large directory holds: at 1/500
// of the bound per entry, a read of it takes several bounds.
const largeDirFiles = 2000

// A real directory, read by the server's own reader under a fake clock that
// moves 1/500 of the bound per entry read: the whole read takes several
// bounds by construction (no wall-clock measurement, #6030) while every step
// makes progress within one, and the full verification reads it as it does
// with the default bound, never "cannot be read". Each step waits until the
// bound has taken the previous progress report, so no goroutine schedule can
// let fake time run past the bound between two reports.
func TestAnchorRead_LargeDirectoryPastBound_FullVerificationReadsIt(t *testing.T) {
	// Not parallel: a full verification takes the cross-replica advisory
	// lock (see rollback_anchor_dir_test.go).
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		dir := t.TempDir()
		e.core.SetAuditAnchorPublisher(auditanchor.New(dir))
		e.log(10, 0)
		_, _, err := e.core.WriteAuditCheckpoint(e.ctx)
		require.NoError(t, err)
		// Entries that are not anchors are listed, opened, hashed and parsed
		// like anchors and authenticate nothing: the outcome below depends
		// only on whether the read finishes.
		for i := range largeDirFiles {
			require.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("filler-%05d.json", i)), []byte("{}"), 0o600))
		}
		base := e.fullVerification(e.core)
		require.NotContains(t, base.NotProvenReason, "cannot be read", "test premise: the directory reads with the default bound")

		const bound = time.Second
		clk := newFakeAnchorClock()
		e.core.SetAuditAnchorPublisher(&clockedAnchorReader{AuditAnchorPublisher: auditanchor.New(dir), clk: clk, step: bound / 500})
		e.core.SetAuditAnchorIOTimeout(bound)
		e.core.SetAuditAnchorClock(clk)
		rep := returnsWithin(t, "the full verification", func() *core.AuditVerifyReport { return e.fullVerification(e.core) })
		require.Greater(t, clk.elapsed(), bound, "test premise: the read of the directory took longer than the bound")
		require.Equal(t, base.Status, rep.Status, "%s", rep.Reason)
		require.Equal(t, base.NotProvenReason, rep.NotProvenReason)
	})
}

// clockedAnchorReader advances clk by step at every progress report of the
// wrapped reader, passes the report on to the bound, and returns to the
// reader only once the bound has re-armed its stall timer for it. Without
// that wait the bound's goroutine took the reports asynchronously, and a
// reader that was not descheduled could move fake time a whole bound ahead
// of it (main at 2286517bf: 3 of 30 runs not_proven under -cpu=1,2,4).
type clockedAnchorReader struct {
	ports.AuditAnchorPublisher
	clk  *fakeAnchorClock
	step time.Duration
}

func (r *clockedAnchorReader) ReadAuditAnchors(ctx context.Context) ([]ports.AuditAnchorFile, error) {
	return r.AuditAnchorPublisher.ReadAuditAnchors(ports.WithAuditAnchorReadProgress(ctx, func() {
		r.clk.advance(r.step)
		ports.ReportAuditAnchorReadProgress(ctx)
		// A wait that times out lets the read go on unsynchronised: the
		// stall bound then fires in fake time and the assertions fail.
		select {
		case <-r.clk.resets:
		case <-time.After(hungDirWait):
		}
	}))
}

// fakeAnchorClock is a core.AuditAnchorClock that moves only when advanced;
// a timer fires once its deadline is reached. Every timer Reset (the bound
// re-arming its stall timer on a progress report) sends on resets.
type fakeAnchorClock struct {
	mu      sync.Mutex
	start   time.Time
	now     time.Time
	timers  []*fakeAnchorTimer
	resets  chan struct{}
	created chan struct{} // a token for every NewTimer, for waitArmed

	// holdSecond, when set before the read starts, delays the creation of the
	// second timer (the bound's stall timer) until the reader has first
	// touched the clock (advance or waitArmed): the interleaving in which the
	// reader runs ahead of the bound, made deterministic.
	holdSecond chan struct{}
	holdOnce   sync.Once
}

// readerStarted releases holdSecond; the reader's first touch of the clock.
func (c *fakeAnchorClock) readerStarted() {
	c.holdOnce.Do(func() {
		if c.holdSecond != nil {
			close(c.holdSecond)
		}
	})
}

func newFakeAnchorClock() *fakeAnchorClock {
	t0 := time.Unix(0, 0)
	return &fakeAnchorClock{start: t0, now: t0, resets: make(chan struct{}, 1), created: make(chan struct{}, 1)}
}

// waitArmed returns once n timers are armed. The bound starts the read in a
// goroutine before it creates its stall timer, so a reader that moves fake
// time at once (a listing that hangs before any progress report) can run
// ahead of that timer: the timer is then armed a whole bound too late and
// never fires, or fires at an elapsed time of two bounds. A reader that
// calls waitArmed(ctx, 2) (the ceiling timer and the stall timer) first
// moves time only against a bound that is fully armed.
func (c *fakeAnchorClock) waitArmed(ctx context.Context, n int) {
	c.readerStarted()
	for c.armed() < n {
		select {
		case <-c.created:
		case <-ctx.Done():
			return
		case <-time.After(hungDirWait):
			return
		}
	}
}

func (c *fakeAnchorClock) armed() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, tm := range c.timers {
		if tm.armed {
			n++
		}
	}
	return n
}

func (c *fakeAnchorClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeAnchorClock) elapsed() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now.Sub(c.start)
}

func (c *fakeAnchorClock) NewTimer(d time.Duration) core.AuditAnchorTimer {
	c.mu.Lock()
	hold, second := c.holdSecond, len(c.timers) == 1
	c.mu.Unlock()
	if hold != nil && second {
		select {
		case <-hold:
		case <-time.After(hungDirWait):
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	tm := &fakeAnchorTimer{clk: c, c: make(chan time.Time, 1), at: c.now.Add(d), armed: true}
	c.timers = append(c.timers, tm)
	select {
	case c.created <- struct{}{}:
	default:
	}
	return tm
}

func (c *fakeAnchorClock) advance(d time.Duration) {
	c.readerStarted()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	for _, tm := range c.timers {
		if tm.armed && !c.now.Before(tm.at) {
			tm.armed = false
			select {
			case tm.c <- c.now:
			default:
			}
		}
	}
}

type fakeAnchorTimer struct {
	clk   *fakeAnchorClock
	c     chan time.Time
	at    time.Time
	armed bool
}

func (t *fakeAnchorTimer) C() <-chan time.Time { return t.c }

func (t *fakeAnchorTimer) Reset(d time.Duration) {
	t.clk.mu.Lock()
	t.at, t.armed = t.clk.now.Add(d), true
	t.clk.mu.Unlock()
	select {
	case t.clk.resets <- struct{}{}:
	default:
	}
}

func (t *fakeAnchorTimer) Stop() {
	t.clk.mu.Lock()
	defer t.clk.mu.Unlock()
	t.armed = false
}
