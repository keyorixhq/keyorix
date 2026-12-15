package k8ssync

import (
	"context"
	"time"
)

// DefaultPassTimeout bounds one reconcile pass. A 429 with a long Retry-After is waited
// out by the fetcher (see backoff.go: up to backoffMaxAttempts tries per request, each
// wait capped), and a pass fetches every mapping in turn, so with a shared per-principal
// limit the waits add up across mappings; without a bound a pass could run for as long
// as the server keeps saying "slow down" and the loop would never reach its next
// interval. 10 minutes is twice the default interval and far above a healthy pass.
const DefaultPassTimeout = 10 * time.Minute

// WithPassTimeout sets the per-pass deadline (config pass_timeout). A non-positive d
// leaves the default in place: there is deliberately no way to switch the bound off.
func WithPassTimeout(d time.Duration) Option {
	return func(e *Engine) {
		if d > 0 {
			e.passTimeout = d
		}
	}
}

// passContext derives the context of the fetch phase of one pass (Reconcile phase 1);
// applying and pruning keep the parent ctx. An Engine built without NewEngine (a
// struct literal in a test) has no deadline.
func (e *Engine) passContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if e.passTimeout <= 0 {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, e.passTimeout)
}
