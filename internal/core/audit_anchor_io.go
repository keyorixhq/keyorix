package core

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/ports"
)

// AuditAnchorIOTimeout bounds each operation on audit.anchor_publication.dir.
// A publication and the catch-up's existence check touch one file and must
// finish within it; a read of the directory (the start-up check, every full
// verification) must make progress within it: list the directory, then read
// the next file. A directory on a hung NFS mount blocks open(2) and
// readdir(2) in the kernel, where no context reaches; publication runs
// inside WithAuditCheckpointLock, so an unbounded call would hold the
// checkpoint lock, and every checkpoint writer behind it, for as long as the
// mount hangs. Past the bound the operation fails like any other publication
// or read failure: counted and reported not_proven (a write), not_proven (a
// read) or a refused start (the start-up read and catch-up). It is never
// treated as success or as an empty directory.
const AuditAnchorIOTimeout = 10 * time.Second

// auditAnchorReadCeilingFactor sets the bound on a whole read that keeps
// making progress: AuditAnchorReadCeiling, 30 times the per-step bound. The
// directory only grows (the server never prunes it), so a read of many files
// is slow but healthy; the ceiling keeps it bounded all the same.
const auditAnchorReadCeilingFactor = 30

// AuditAnchorReadCeiling bounds a whole read of the directory that keeps
// making progress (5 minutes). Past it the read fails like a stalled one,
// and the message says to prune the directory.
const AuditAnchorReadCeiling = auditAnchorReadCeilingFactor * AuditAnchorIOTimeout

// boundedAnchorPublisher runs every call of the wrapped publisher in its own
// goroutine and stops waiting at the bound. A call that is still blocked
// keeps running (a syscall on a hung mount cannot be interrupted); while
// one is, every new call fails at once instead of adding another blocked
// goroutine per checkpoint and per verification.
type boundedAnchorPublisher struct {
	pub ports.AuditAnchorPublisher

	mu      sync.Mutex
	timeout time.Duration
	clock   AuditAnchorClock
	// blocked counts calls past their bound that have not returned yet;
	// blockedSince is when the oldest of them started.
	blocked      int
	blockedSince time.Time
}

var _ ports.AuditAnchorPublisher = (*boundedAnchorPublisher)(nil)

func newBoundedAnchorPublisher(p ports.AuditAnchorPublisher) *boundedAnchorPublisher {
	return &boundedAnchorPublisher{pub: p, timeout: AuditAnchorIOTimeout, clock: realAnchorClock{}}
}

// AuditAnchorClock is the time source of the bounds: the real clock, or a
// fake one a test advances so that a read crosses the bound by construction
// instead of by a measured wall-clock time (#6030).
type AuditAnchorClock interface {
	Now() time.Time
	NewTimer(d time.Duration) AuditAnchorTimer
}

// AuditAnchorTimer is the part of *time.Timer the bounds use.
type AuditAnchorTimer interface {
	C() <-chan time.Time
	Reset(d time.Duration)
	Stop()
}

type realAnchorClock struct{}

func (realAnchorClock) Now() time.Time { return time.Now() }
func (realAnchorClock) NewTimer(d time.Duration) AuditAnchorTimer {
	return realAnchorTimer{time.NewTimer(d)}
}

type realAnchorTimer struct{ t *time.Timer }

func (r realAnchorTimer) C() <-chan time.Time   { return r.t.C }
func (r realAnchorTimer) Reset(d time.Duration) { r.t.Reset(d) }
func (r realAnchorTimer) Stop()                 { r.t.Stop() }

// SetAuditAnchorClock replaces the real clock of the bounds. Tests only, on
// the same terms as SetAuditAnchorIOTimeout; nil keeps the current clock.
func (c *KeyorixCore) SetAuditAnchorClock(clk AuditAnchorClock) {
	ap := c.auditAnchors
	if ap == nil || clk == nil {
		return
	}
	if b, ok := ap.pub.(*boundedAnchorPublisher); ok {
		b.mu.Lock()
		b.clock = clk
		b.mu.Unlock()
	}
}

// SetAuditAnchorIOTimeout replaces AuditAnchorIOTimeout (and with it the read
// ceiling, 30 times d) for the publisher wired by SetAuditAnchorPublisher.
// Tests only: call it right after SetAuditAnchorPublisher, before the
// publisher is used (it is not synchronised with a concurrent
// SetAuditAnchorPublisher). d <= 0 keeps the default.
func (c *KeyorixCore) SetAuditAnchorIOTimeout(d time.Duration) {
	ap := c.auditAnchors
	if ap == nil || d <= 0 {
		return
	}
	if b, ok := ap.pub.(*boundedAnchorPublisher); ok {
		b.mu.Lock()
		b.timeout = d
		b.mu.Unlock()
	}
}

func (b *boundedAnchorPublisher) Dir() string { return b.pub.Dir() }

func (b *boundedAnchorPublisher) PublishAuditAnchor(ctx context.Context, a ports.AuditAnchor) (string, error) {
	return boundedAnchorCall(ctx, b, "the publication", false, func(ctx context.Context) (string, error) {
		return b.pub.PublishAuditAnchor(ctx, a)
	})
}

func (b *boundedAnchorPublisher) AnchorPublished(ctx context.Context, a ports.AuditAnchor) (bool, error) {
	return boundedAnchorCall(ctx, b, "the look-up", false, func(ctx context.Context) (bool, error) {
		return b.pub.AnchorPublished(ctx, a)
	})
}

func (b *boundedAnchorPublisher) ReadAuditAnchors(ctx context.Context) ([]ports.AuditAnchorFile, error) {
	return boundedAnchorCall(ctx, b, "the read", true, func(ctx context.Context) ([]ports.AuditAnchorFile, error) {
		return b.pub.ReadAuditAnchors(ctx)
	})
}

// boundedAnchorCall runs fn and returns its result, or an error once the
// bound (or ctx) ends the wait. Without progress the bound is b.timeout for
// the whole call. With progress (a read) it is b.timeout without a progress
// report (ports.ReportAuditAnchorReadProgress), and 30 times b.timeout for
// the whole call. Only a call cut off by its own bound counts as blocked: a
// caller that cancelled ctx says nothing about the mount. The error does not
// repeat the directory: the callers' messages name it.
func boundedAnchorCall[T any](ctx context.Context, b *boundedAnchorPublisher, op string, progress bool, fn func(context.Context) (T, error)) (T, error) {
	var zero T
	b.mu.Lock()
	if b.blocked > 0 {
		since := b.blockedSince
		b.mu.Unlock()
		return zero, fmt.Errorf("%s was not attempted: an earlier operation on the anchor directory has not returned since %s (a hung or unresponsive mount?)",
			op, since.UTC().Format(time.RFC3339))
	}
	d, clk := b.timeout, b.clock
	b.mu.Unlock()

	start := clk.Now()
	whole := d
	if progress {
		whole = auditAnchorReadCeilingFactor * d
	}
	callCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	ceiling := clk.NewTimer(whole)
	defer ceiling.Stop()
	moved := make(chan struct{}, 1)
	if progress {
		callCtx = ports.WithAuditAnchorReadProgress(callCtx, func() {
			select {
			case moved <- struct{}{}:
			default:
			}
		})
	}
	type result struct {
		v   T
		err error
	}
	done := make(chan result, 1)
	go func() {
		v, err := fn(callCtx)
		done <- result{v, err}
	}()
	stall := clk.NewTimer(d)
	defer stall.Stop()
	var why error
wait:
	for {
		select {
		case r := <-done:
			return r.v, r.err
		case <-moved:
			stall.Reset(d)
		case <-stall.C():
			if !progress {
				why = fmt.Errorf("%s did not finish within %s (a hung or unresponsive mount?): %w", op, d, context.DeadlineExceeded)
			} else {
				why = fmt.Errorf("%s did not finish within %s without progress (a hung or unresponsive mount?): %w", op, d, context.DeadlineExceeded)
			}
			break wait
		case <-ctx.Done():
			why = fmt.Errorf("%s was stopped by its caller: %w", op, ctx.Err())
			break wait
		case <-ceiling.C():
			if !progress {
				why = fmt.Errorf("%s did not finish within %s (a hung or unresponsive mount?): %w", op, d, context.DeadlineExceeded)
			} else {
				why = fmt.Errorf("%s did not finish within %s (a hung mount, or more files than can be read in that time: prune the directory as docs/configuration.d/audit__anchor_publication__dir.md \"Sizing and retention\" describes): %w", op, whole, context.DeadlineExceeded)
			}
			break wait
		}
	}
	cancel() // a read still making progress stops at its next entry
	select {
	case r := <-done: // finished as the bound ended
		if r.err != nil {
			// Most likely the bound's own cancellation: say why it came.
			return zero, why
		}
		return r.v, nil
	default:
	}
	if ctx.Err() != nil {
		return zero, why
	}
	b.mu.Lock()
	if b.blocked == 0 {
		b.blockedSince = start
	}
	b.blocked++
	b.mu.Unlock()
	go func() {
		<-done
		b.mu.Lock()
		b.blocked--
		b.mu.Unlock()
	}()
	return zero, why
}
