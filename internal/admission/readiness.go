package admission

// readiness.go — ADR-142 section 8: when sustained shedding makes /readyz
// answer 503 {"status":"not_ready","reason":"overloaded"}. Four rules:
//
//  1. Entry: refusals in each of the last 10 one-second buckets, and at least
//     5 percent of the admission decisions in that window refused.
//  2. Exit: 15 s with no refusal and in-flight below half the limit.
//  3. Never the only replica: without a ClusterCap (SQLite, single node by
//     design) the replica never reports overloaded; with one, it needs another
//     live replica.
//  4. Cluster cap: the switch to overloaded happens only inside the cap's
//     transaction, which allows it only while, with this replica, fewer than
//     half of the live replicas are overloaded. A cap that does not answer
//     within 200 ms keeps the replica ready.
//
// What this does not do: it never refuses or delays a request (the Limiter
// does that), it never touches /health, and the /readyz handler reads only
// the in-memory flag, never the database.

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// EntryWindow is the number of one-second buckets that must each hold a
	// refusal before the replica reports overloaded (rule 1).
	EntryWindow = 10
	// EntryMinRefusedPercent is the share of the window's decisions that must
	// be refusals (rule 1).
	EntryMinRefusedPercent = 5
	// ExitCalm is how long the replica must refuse nothing before it reports
	// ready again (rule 2).
	ExitCalm = 15 * time.Second
	// PresenceBeatInterval is how often a replica writes its presence row (rule 4).
	PresenceBeatInterval = 5 * time.Second
	// PresenceLiveWindow is how old a presence row may be and still count as a
	// live replica (rule 4).
	PresenceLiveWindow = 15 * time.Second
	// CapDecisionTimeout bounds the cluster-cap transaction; past it the
	// replica stays ready (rule 4).
	CapDecisionTimeout = 200 * time.Millisecond
	// tickInterval is how often Run re-evaluates the rules.
	tickInterval = time.Second
	// ringSize holds the entry window plus the current, still filling second.
	ringSize = EntryWindow + 1
)

// ClusterCap is the cluster-wide half of readiness (rules 3 and 4). The
// PostgreSQL implementation is internal/storage ReplicaPresence; SQLite has none.
type ClusterCap interface {
	// Beat records this replica as live now with its overloaded flag, and
	// returns how many OTHER replicas are live.
	Beat(ctx context.Context, overloaded bool) (liveOthers int, err error)
	// TryMarkOverloaded marks this replica overloaded, in one transaction, only
	// if at least one other replica is live and, with this one, fewer than half
	// of the live replicas are marked overloaded. It reports whether it did.
	TryMarkOverloaded(ctx context.Context) (bool, error)
}

type bucket struct {
	sec       int64
	decisions int64
	refusals  int64
}

// Readiness is one replica's overload state for /readyz. A nil *Readiness is
// never overloaded (the admission limit is off).
type Readiness struct {
	now      func() time.Time
	inFlight func() (n, limit int)

	mu          sync.Mutex
	ring        [ringSize]bucket
	lastRefusal time.Time
	cap         ClusterCap

	overloaded atomic.Bool
}

// NewReadiness returns a Readiness that reads the clock from now and the
// limiter's normal in-flight count and limit from inFlight. cap may be nil
// (single node: never overloaded).
func NewReadiness(now func() time.Time, inFlight func() (n, limit int), cap ClusterCap) *Readiness {
	readinessOverloaded.Set(0)
	return &Readiness{now: now, inFlight: inFlight, cap: cap}
}

// Overloaded reports whether /readyz should answer 503 overloaded. It reads
// memory only.
func (r *Readiness) Overloaded() bool {
	return r != nil && r.overloaded.Load()
}

// Record counts one admission decision of the limit (an exempt request is
// not one).
func (r *Readiness) Record(refused bool) {
	if r == nil {
		return
	}
	now := r.now()
	sec := now.Unix()
	r.mu.Lock()
	b := &r.ring[sec%ringSize]
	if b.sec != sec {
		*b = bucket{sec: sec}
	}
	b.decisions++
	if refused {
		b.refusals++
		r.lastRefusal = now
	}
	r.mu.Unlock()
}

// entryHolds is rule 1 for the EntryWindow complete seconds before now.
func (r *Readiness) entryHolds(now time.Time) bool {
	cur := now.Unix()
	var decisions, refusals int64
	r.mu.Lock()
	defer r.mu.Unlock()
	for sec := cur - EntryWindow; sec < cur; sec++ {
		b := r.ring[sec%ringSize]
		if b.sec != sec || b.refusals == 0 {
			return false
		}
		decisions += b.decisions
		refusals += b.refusals
	}
	return refusals*100 >= decisions*EntryMinRefusedPercent
}

// exitHolds is rule 2.
func (r *Readiness) exitHolds(now time.Time) bool {
	r.mu.Lock()
	last := r.lastRefusal
	r.mu.Unlock()
	if now.Sub(last) < ExitCalm {
		return false
	}
	n, limit := r.inFlight()
	return n*2 < limit
}

func (r *Readiness) clusterCap() ClusterCap {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cap
}

func (r *Readiness) set(overloaded bool) {
	if r.overloaded.Swap(overloaded) == overloaded {
		return
	}
	if overloaded {
		readinessOverloaded.Set(1)
		readinessTransitions.WithLabelValues("overloaded").Inc()
	} else {
		readinessOverloaded.Set(0)
		readinessTransitions.WithLabelValues("ready").Inc()
	}
}

// Tick evaluates the entry and exit rules once. Run calls it every second.
func (r *Readiness) Tick(ctx context.Context) {
	if r == nil {
		return
	}
	now := r.now()
	if r.overloaded.Load() {
		if r.exitHolds(now) {
			r.set(false)
			_ = r.Beat(ctx) // clear the presence flag now; Run logs a failing write
		}
		return
	}
	c := r.clusterCap()
	if c == nil || !r.entryHolds(now) {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, CapDecisionTimeout)
	ok, err := c.TryMarkOverloaded(cctx)
	cancel()
	if err == nil && ok {
		r.set(true)
	}
}

// Beat writes this replica's presence row. An overloaded replica that finds
// no other live replica, or cannot write its row, reports ready again: rule 3,
// and the cap fails open.
func (r *Readiness) Beat(ctx context.Context) error {
	if r == nil {
		return nil
	}
	c := r.clusterCap()
	if c == nil {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, PresenceBeatInterval)
	others, err := c.Beat(cctx, r.overloaded.Load())
	cancel()
	if err != nil || others == 0 {
		r.set(false)
	}
	return err
}

// Run attaches cap and evaluates the rules every second, writing the presence
// row every PresenceBeatInterval, until ctx ends. With a nil cap it returns at
// once: the replica is single node and never reports overloaded. logf reports
// a failed presence write and its recovery.
func (r *Readiness) Run(ctx context.Context, cap ClusterCap, logf func(format string, args ...any)) {
	if r == nil || cap == nil {
		return
	}
	r.mu.Lock()
	r.cap = cap
	r.mu.Unlock()
	tick := time.NewTicker(tickInterval)
	defer tick.Stop()
	failures := 0
	beat := func() {
		if err := r.Beat(ctx); err != nil {
			failures++
			if failures == 1 || failures%60 == 0 {
				logf("WARNING: admission readiness: could not write this replica's presence row (%d failed write(s) in a row; /readyz stays ready until it can): %v", failures, err)
			}
		} else if failures > 0 {
			logf("admission readiness: presence row written again after %d failed write(s)", failures)
			failures = 0
		}
	}
	beat()
	lastBeat := r.now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		r.Tick(ctx)
		if r.now().Sub(lastBeat) >= PresenceBeatInterval {
			beat()
			lastBeat = r.now()
		}
	}
}
