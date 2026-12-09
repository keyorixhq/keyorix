package core

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/ports"
)

// AuditAnchorIOTimeout bounds each operation on audit.anchor_publication.dir
// (a publication, the catch-up's existence check, a read of the directory).
// A directory on a hung NFS mount blocks open(2) and readdir(2) in the
// kernel, where no context reaches; publication runs inside
// WithAuditCheckpointLock, so an unbounded call would hold the checkpoint
// lock, and every checkpoint writer behind it, for as long as the mount
// hangs. Past the bound the operation fails like any other publication or
// read failure: counted and reported not_proven (a write), not_proven (a
// read) or a refused start (the start-up read and catch-up). It is never
// treated as success or as an empty directory.
const AuditAnchorIOTimeout = 10 * time.Second

// boundedAnchorPublisher runs every call of the wrapped publisher in its own
// goroutine and stops waiting at the bound. A call that is still blocked
// keeps running (a syscall on a hung mount cannot be interrupted); while
// one is, every new call fails at once instead of adding another blocked
// goroutine per checkpoint and per verification.
type boundedAnchorPublisher struct {
	pub ports.AuditAnchorPublisher

	mu      sync.Mutex
	timeout time.Duration
	// blocked counts calls past their bound that have not returned yet;
	// blockedSince is when the oldest of them started.
	blocked      int
	blockedSince time.Time
}

var _ ports.AuditAnchorPublisher = (*boundedAnchorPublisher)(nil)

func newBoundedAnchorPublisher(p ports.AuditAnchorPublisher) *boundedAnchorPublisher {
	return &boundedAnchorPublisher{pub: p, timeout: AuditAnchorIOTimeout}
}

// SetAuditAnchorIOTimeout replaces AuditAnchorIOTimeout for the publisher
// wired by SetAuditAnchorPublisher (tests; d <= 0 keeps the default).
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
	return boundedAnchorCall(ctx, b, "the publication", func(ctx context.Context) (string, error) {
		return b.pub.PublishAuditAnchor(ctx, a)
	})
}

func (b *boundedAnchorPublisher) AnchorPublished(ctx context.Context, a ports.AuditAnchor) (bool, error) {
	return boundedAnchorCall(ctx, b, "the look-up", func(ctx context.Context) (bool, error) {
		return b.pub.AnchorPublished(ctx, a)
	})
}

func (b *boundedAnchorPublisher) ReadAuditAnchors(ctx context.Context) ([]ports.AuditAnchorFile, error) {
	return boundedAnchorCall(ctx, b, "the read", func(ctx context.Context) ([]ports.AuditAnchorFile, error) {
		return b.pub.ReadAuditAnchors(ctx)
	})
}

// boundedAnchorCall runs fn with ctx bounded by b.timeout and returns its
// result, or an error once the bound (or ctx) ends the wait. The error does
// not repeat the directory: the callers' messages name it.
func boundedAnchorCall[T any](ctx context.Context, b *boundedAnchorPublisher, op string, fn func(context.Context) (T, error)) (T, error) {
	var zero T
	b.mu.Lock()
	if b.blocked > 0 {
		since := b.blockedSince
		b.mu.Unlock()
		return zero, fmt.Errorf("%s was not attempted: an earlier operation on the anchor directory has not returned since %s (a hung or unresponsive mount?)",
			op, since.UTC().Format(time.RFC3339))
	}
	d := b.timeout
	b.mu.Unlock()

	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	type result struct {
		v   T
		err error
	}
	done := make(chan result, 1)
	go func() {
		v, err := fn(ctx)
		done <- result{v, err}
	}()
	select {
	case r := <-done:
		return r.v, r.err
	case <-ctx.Done():
	}
	select {
	case r := <-done: // finished as the bound ended
		return r.v, r.err
	default:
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
	return zero, fmt.Errorf("%s did not finish within %s (a hung or unresponsive mount?): %w", op, d, ctx.Err())
}
