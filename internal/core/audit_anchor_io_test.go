package core

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/ports"
)

// blockingAnchorDir blocks every call until release, ignoring ctx (a hung
// mount), and counts the calls that reached it.
type blockingAnchorDir struct {
	release chan struct{}
	calls   atomic.Int32
}

func (d *blockingAnchorDir) Dir() string { return "/anchors" }

func (d *blockingAnchorDir) PublishAuditAnchor(context.Context, ports.AuditAnchor) (string, error) {
	d.calls.Add(1)
	<-d.release
	return "", errors.New("released")
}

func (d *blockingAnchorDir) AnchorPublished(context.Context, ports.AuditAnchor) (bool, error) {
	d.calls.Add(1)
	<-d.release
	return false, errors.New("released")
}

func (d *blockingAnchorDir) ReadAuditAnchors(context.Context) ([]ports.AuditAnchorFile, error) {
	d.calls.Add(1)
	<-d.release
	return nil, errors.New("released")
}

// ANCHOR-TAILS-L6 review (LOW): a call its caller cancelled says nothing
// about the mount. It is not counted as blocked, so the next operation is
// attempted rather than refused as "not attempted", and the error names the
// cancellation, not the bound. A call cut off by the bound still is.
func TestBoundedAnchorCall_CallerCancelNotCountedAsBlocked(t *testing.T) {
	d := &blockingAnchorDir{release: make(chan struct{})}
	t.Cleanup(func() { close(d.release) })
	b := newBoundedAnchorPublisher(d)
	b.timeout = time.Hour

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(20*time.Millisecond, cancel)
	_, err := b.ReadAuditAnchors(ctx)
	require.ErrorIs(t, err, context.Canceled)
	require.Contains(t, err.Error(), "was stopped by its caller")
	b.mu.Lock()
	require.Zero(t, b.blocked)
	b.timeout = 50 * time.Millisecond
	b.mu.Unlock()

	_, err = b.PublishAuditAnchor(context.Background(), ports.AuditAnchor{})
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Contains(t, err.Error(), "did not finish within 50ms")
	require.Equal(t, int32(2), d.calls.Load(), "the publication was attempted")

	_, err = b.PublishAuditAnchor(context.Background(), ports.AuditAnchor{})
	require.ErrorContains(t, err, "was not attempted", "a call past its own bound is counted as blocked")
	require.Equal(t, int32(2), d.calls.Load())
}

// #6030: the clock seam is test-only. A publisher wired the production way
// runs its bounds on the real clock with AuditAnchorIOTimeout (10s) and a
// 5-minute read ceiling; SetAuditAnchorClock(nil) and SetAuditAnchorIOTimeout(0)
// keep them; and the real clock is time.Now and time.NewTimer.
func TestBoundedAnchorPublisher_DefaultsToRealClockAndTimeout(t *testing.T) {
	require.Equal(t, 10*time.Second, AuditAnchorIOTimeout)
	require.Equal(t, 5*time.Minute, AuditAnchorReadCeiling)

	c := &KeyorixCore{}
	c.SetAuditAnchorPublisher(&blockingAnchorDir{release: make(chan struct{})})
	c.SetAuditAnchorClock(nil)
	c.SetAuditAnchorIOTimeout(0)
	b, ok := c.auditAnchors.pub.(*boundedAnchorPublisher)
	require.True(t, ok, "SetAuditAnchorPublisher must wrap the publisher in the bound")
	b.mu.Lock()
	clk, timeout := b.clock, b.timeout
	b.mu.Unlock()
	require.Equal(t, AuditAnchorIOTimeout, timeout)
	require.IsType(t, realAnchorClock{}, clk)

	before := time.Now()
	now := clk.Now()
	require.False(t, now.Before(before) || now.After(time.Now()), "the real clock is time.Now")
	tm := clk.NewTimer(time.Millisecond)
	defer tm.Stop()
	for _, what := range []string{"a real-clock timer", "a reset real-clock timer"} {
		select {
		case <-tm.C():
		case <-time.After(10 * time.Second):
			t.Fatalf("%s did not fire", what)
		}
		tm.Reset(time.Millisecond)
	}
}
