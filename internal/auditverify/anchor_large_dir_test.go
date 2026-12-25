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
// with the default bound, never "cannot be read".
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
// wrapped reader, before passing the report on to the bound. It then waits
// until the bound has taken the report (it re-arms its stall timer): on a
// real clock that takes microseconds, but the fake clock does not move by
// itself, so without the wait a reader that is scheduled ahead of the bound's
// watcher can move the clock past the stall deadline before the report is
// seen (observed at GOMAXPROCS=1).
type clockedAnchorReader struct {
	ports.AuditAnchorPublisher
	clk  *fakeAnchorClock
	step time.Duration
}

func (r *clockedAnchorReader) ReadAuditAnchors(ctx context.Context) ([]ports.AuditAnchorFile, error) {
	return r.AuditAnchorPublisher.ReadAuditAnchors(ports.WithAuditAnchorReadProgress(ctx, func() {
		r.clk.advance(r.step)
		ports.ReportAuditAnchorReadProgress(ctx)
		select {
		case <-r.clk.rearmed:
		case <-ctx.Done(): // the bound ended the read
		}
	}))
}

// fakeAnchorClock is a core.AuditAnchorClock that moves only when advanced;
// a timer fires once its deadline is reached. rearmed gets a signal each time
// a timer is Reset.
type fakeAnchorClock struct {
	mu      sync.Mutex
	start   time.Time
	now     time.Time
	timers  []*fakeAnchorTimer
	rearmed chan struct{}
}

func newFakeAnchorClock() *fakeAnchorClock {
	t0 := time.Unix(0, 0)
	return &fakeAnchorClock{start: t0, now: t0, rearmed: make(chan struct{}, 1)}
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
	defer c.mu.Unlock()
	tm := &fakeAnchorTimer{clk: c, c: make(chan time.Time, 1), at: c.now.Add(d), armed: true}
	c.timers = append(c.timers, tm)
	return tm
}

func (c *fakeAnchorClock) advance(d time.Duration) {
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
	defer t.clk.mu.Unlock()
	t.at, t.armed = t.clk.now.Add(d), true
	select {
	case t.clk.rearmed <- struct{}{}:
	default:
	}
}

func (t *fakeAnchorTimer) Stop() {
	t.clk.mu.Lock()
	defer t.clk.mu.Unlock()
	t.armed = false
}
