// Package admission is the per-replica in-flight limit of ADR-142: how many
// authenticated API requests a replica works on at once, over REST and gRPC
// together. A request over the limit waits a bounded time for a slot and is
// otherwise refused before its handler runs; the narrowing and emergency classes
// (classes.go) are never refused. Sustained refusals feed readiness.go, which
// lets /readyz report the replica overloaded. The HTTP middleware (server/middleware
// Admission) and the gRPC interceptors (server/grpc/interceptors) both ask the
// one Limiter that For returns for their shared config.
//
// What this does not do: it never cancels, times out or otherwise touches an
// admitted request; it bounds no unauthenticated work (the transports call it
// only after authentication); it is not cluster-wide (only readiness.go's cap is).
package admission

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
)

// Transport labels the listener a decision was made for.
type Transport string

const (
	HTTP Transport = "http"
	GRPC Transport = "grpc"
)

// Reason says why a request was refused. The set is closed.
type Reason string

const (
	// Admitted is the zero Reason: the request got a slot (or was exempt).
	Admitted Reason = ""
	// ReasonTimeout: the request waited max_wait (or until its context ended)
	// and no slot freed up.
	ReasonTimeout Reason = "timeout"
	// ReasonQueueFull: max_waiting requests were already waiting.
	ReasonQueueFull Reason = "queue_full"
)

// Message is the whole client-visible explanation of a refusal on both
// transports: it names no backend, lock or driver.
const Message = "The service is temporarily busy. Please retry shortly."

// Limiter is one replica's admission limit. A nil *Limiter admits everything
// and counts nothing (server.admission.enabled: false).
type Limiter struct {
	slots      chan struct{}
	exports    chan struct{}
	maxWait    time.Duration
	maxWaiting int64
	waiting    atomic.Int64
	retryAfter int
	readiness  *Readiness
}

// New builds a Limiter from a validated, enabled config; it returns nil for a
// disabled one.
func New(cfg config.AdmissionConfig) *Limiter {
	if !cfg.Enabled || cfg.MaxInFlight <= 0 {
		return nil
	}
	l := &Limiter{
		slots:      make(chan struct{}, cfg.MaxInFlight),
		exports:    make(chan struct{}, max(cfg.GetExportMaxInFlight(), 1)),
		maxWait:    cfg.GetMaxWait(),
		maxWaiting: int64(cfg.GetMaxWaiting()),
		retryAfter: cfg.GetRetryAfterSeconds(),
	}
	l.readiness = NewReadiness(time.Now, l.normalInFlight, nil)
	limitGauge.WithLabelValues(string(Normal)).Set(float64(cap(l.slots)))
	limitGauge.WithLabelValues(string(Export)).Set(float64(cap(l.exports)))
	return l
}

var shared sync.Map // *config.AdmissionConfig -> *Limiter

// For returns the process's one Limiter for cfg: the HTTP router and the gRPC
// server are built from the same *config.Config, so both get the same Limiter
// and share one limit (ADR-142 section 5). Nil for a disabled config.
func For(cfg *config.AdmissionConfig) *Limiter {
	if cfg == nil || !cfg.Enabled {
		return nil
	}
	if v, ok := shared.Load(cfg); ok {
		return v.(*Limiter)
	}
	v, _ := shared.LoadOrStore(cfg, New(*cfg))
	return v.(*Limiter)
}

// Readiness is the limiter's /readyz overload state; nil for a nil Limiter.
func (l *Limiter) Readiness() *Readiness {
	if l == nil {
		return nil
	}
	return l.readiness
}

// normalInFlight is the normal slots in use and the limit, for readiness's exit rule.
func (l *Limiter) normalInFlight() (n, limit int) {
	return len(l.slots), cap(l.slots)
}

// RetryAfterSeconds is the Retry-After value a refusal carries.
func (l *Limiter) RetryAfterSeconds() int {
	if l == nil {
		return config.DefaultAdmissionRetryAfterSeconds
	}
	return l.retryAfter
}

// Admit decides once, before the handler runs, whether a request of class may
// proceed. On admission it returns a release func the caller must call when the
// handler returns (a defer in the handler's goroutine, so it also runs on a
// panic); release is safe to call more than once. On refusal release is nil and
// the reason is set; the caller answers without running the handler.
//
// An exempt class (narrowing, emergency) never waits and is never refused; it
// is counted in the in-flight gauge but takes no slot. An export takes one of
// the export sub-limit's slots and then a normal one, within the same wait.
func (l *Limiter) Admit(ctx context.Context, tr Transport, class Class) (release func(), refused Reason) {
	if l == nil {
		return func() {}, Admitted
	}
	if class.Exempt() {
		exemptTotal.WithLabelValues(string(tr), string(class)).Inc()
		inFlight.WithLabelValues(string(class)).Inc()
		return once(func() { inFlight.WithLabelValues(string(class)).Dec() }), Admitted
	}
	if class != Export {
		class = Normal
	}
	start := time.Now()
	deadline := start.Add(l.maxWait)
	if class == Export {
		if r := l.acquire(ctx, l.exports, deadline); r != Admitted {
			// The export sub-limit, not the server's capacity: not an
			// overload decision for readiness.
			l.refuse(tr, class, r, start, false)
			return nil, r
		}
	}
	if r := l.acquire(ctx, l.slots, deadline); r != Admitted {
		if class == Export {
			<-l.exports
		}
		l.refuse(tr, class, r, start, true)
		return nil, r
	}
	waitSeconds.WithLabelValues("admitted").Observe(time.Since(start).Seconds())
	l.readiness.Record(false)
	inFlight.WithLabelValues(string(class)).Inc()
	return once(func() {
		<-l.slots
		if class == Export {
			<-l.exports
		}
		inFlight.WithLabelValues(string(class)).Dec()
	}), Admitted
}

// refuse records a refusal; overload is false for a refusal by the export
// sub-limit, which readiness does not count.
func (l *Limiter) refuse(tr Transport, class Class, r Reason, start time.Time, overload bool) {
	waitSeconds.WithLabelValues("refused").Observe(time.Since(start).Seconds())
	refusedTotal.WithLabelValues(string(tr), string(class), string(r)).Inc()
	if overload {
		l.readiness.Record(true)
	}
}

// acquire takes one slot of ch, waiting until deadline (or the request's own
// context ends) when none is free and fewer than maxWaiting already wait.
func (l *Limiter) acquire(ctx context.Context, ch chan struct{}, deadline time.Time) Reason {
	select {
	case ch <- struct{}{}:
		return Admitted
	default:
	}
	if l.waiting.Add(1) > l.maxWaiting {
		l.waiting.Add(-1)
		return ReasonQueueFull
	}
	waitingGauge.Inc()
	defer func() {
		l.waiting.Add(-1)
		waitingGauge.Dec()
	}()
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case ch <- struct{}{}:
		return Admitted
	case <-timer.C:
		return ReasonTimeout
	case <-ctx.Done():
		return ReasonTimeout
	}
}

func once(f func()) func() {
	var done atomic.Bool
	return func() {
		if done.CompareAndSwap(false, true) {
			f()
		}
	}
}
