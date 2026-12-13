// local_audit_strict_gather.go — PERF-AUDIT-STRICT-BATCH-1: under strict audit
// durability on Postgres, the flusher waits briefly for the callers its last
// commit released, so they share the next fsync instead of splitting into two
// batches that take turns.
//
// Why: with strict, every audited read waits for its batch's COMMIT, and on a
// slow disk the COMMIT is the fsync (about 1.1 ms on cloud Block Storage). The
// serial flusher starts the next batch with whatever queued during the last
// commit. The callers that commit released come back a request later, find a
// commit already running and queue for the one after it. Ten closed-loop
// readers settle into two groups that take turns, measured at 1 and 9 items
// (mean 5.0, as on Block): half the fsyncs carry one event.
//
// The rule: when the flusher goes idle after sending batches, it remembers how
// many callers its last batches released (the last batch, or the last
// auditPipelineDepth batches when pipelined: older ones' callers have come
// back already) plus how many items were already queued (target), and a deadline: the release time plus the shorter of
// auditStrictGatherMax and three quarters of how long a commit cycle takes
// (smoothed over the last cycles).
// Gathering pays only when the callers come back faster than a commit takes
// (one commit per round instead of two groups taking turns, each round a wait
// plus a commit instead of two commits); the 3/4 keeps a successful wait at
// least 14 % ahead of taking turns, and callers slower than that miss the
// deadline and turn waiting off (below). A batch formed
// before the deadline waits for more items until it holds target items or the
// deadline passes; a batch formed after it never waits. So:
//   - a lone caller (target 1) and a caller after a pause never wait;
//   - no item waits longer than auditStrictGatherMax, nor longer than three
//     quarters of the smoothed commit cycle, so the wait costs less than the
//     commit it saves; a smoothed cycle shorter than auditStrictGatherMinCycle
//     (fast storage) opens no window;
//   - a wait that runs to its deadline without its target turns waiting off
//     for the next auditStrictGatherBackoff cycles, so callers slower than the
//     window cost one window per that many commits, not one per commit;
//   - nothing waits while a batch is in flight: the wait is only taken with no
//     pipelined batch outstanding, so no caller's result is held back by it.
//
// The batch is still formed in queue order and committed as before, so chain
// order, the fail-closed paths and every item's result are unchanged: only the
// moment the batch is closed moves. Standard durability (no fsync wait to
// share), SQLite and a store with an explicit linger window are unaffected.
package store

import "time"

// auditStrictGatherMax bounds how long a strict batch waits for released
// callers to come back, and auditStrictGatherMinCycle is the shortest commit
// cycle that makes the flusher wait at all: with faster commits, waiting for
// the slowest caller of a group costs more than the commit it saves (measured
// in the PERF-AUDIT-STRICT-BATCH-1 PR). Variables only so the opt-in load
// harness can sweep them.
var (
	auditStrictGatherMax      = time.Millisecond
	auditStrictGatherMinCycle = 750 * time.Microsecond
)

// auditStrictGatherBackoff is how many commit cycles the flusher skips the
// wait after a wait ran to its deadline without its target: callers that come
// back slower than the window would only add the window to every request.
const auditStrictGatherBackoff = 64

// auditStrictGatherWindowForTest, when nonzero (tests only), replaces the
// window so a test does not depend on how long a commit took.
var auditStrictGatherWindowForTest time.Duration

// The gather tunables above are read once per flusher run, in
// newAuditStrictGather, and copied into the state: idle reads only the copies,
// so a test that sets or restores a tunable while an earlier flusher is still
// alive does not race with it.

// auditStrictGather is the flusher goroutine's gather state; only that
// goroutine uses it. nil when the store does not gather.
type auditStrictGather struct {
	depth    int                     // batches whose callers can still be on their way back
	recent   [auditPipelineDepth]int // sizes of the last batches sent since idle, newest first
	sent     int                     // items in recent[:depth]
	sentAt   time.Time               // when the newest of them was sent
	target   int                     // items the next batch waits for
	deadline time.Time               // the next batch waits no later than this
	skip     int                     // commit cycles left without a wait after a missed one
	cycle    time.Duration           // smoothed commit cycle (1/8 of each new one)

	maxWait    time.Duration // auditStrictGatherMax at run start
	minCycle   time.Duration // auditStrictGatherMinCycle at run start
	testWindow time.Duration // auditStrictGatherWindowForTest at run start
}

// newAuditStrictGather returns the gather state for one flusher run, or nil
// when this store does not gather: only Postgres with strict durability and no
// linger window. pipelined says the run keeps up to auditPipelineDepth batches
// in flight; otherwise each batch has its result before the next is sent.
func (ls *LocalStorage) newAuditStrictGather(pipelined bool) *auditStrictGather {
	if ls.db == nil || ls.db.Dialector.Name() != "postgres" || ls.auditSkipDurableSync || ls.auditFlusherLingerWindow > 0 {
		return nil
	}
	g := &auditStrictGather{
		depth:      1,
		maxWait:    auditStrictGatherMax,
		minCycle:   auditStrictGatherMinCycle,
		testWindow: auditStrictGatherWindowForTest,
	}
	if pipelined {
		g.depth = auditPipelineDepth
	}
	return g
}

// sending records that the flusher sends a batch of n items. Only the last
// depth batches count toward the next target: a caller released by an older
// batch had its result before the newer ones were sent, so it has come back
// already (or is in one of them) and is not counted twice.
func (g *auditStrictGather) sending(n int) {
	if g == nil {
		return
	}
	copy(g.recent[1:g.depth], g.recent[:g.depth-1])
	g.recent[0] = n
	g.sent = 0
	for _, k := range g.recent[:g.depth] {
		g.sent += k
	}
	g.sentAt = time.Now()
}

// idle records that every batch sent has its result and the flusher is about
// to wait for items, with queued items already in its queue. Without a batch
// sent since the last call it keeps the earlier target and deadline.
func (g *auditStrictGather) idle(queued int) {
	if g == nil || g.sent == 0 {
		return
	}
	now := time.Now()
	if cycle := now.Sub(g.sentAt); g.cycle == 0 {
		g.cycle = cycle
	} else {
		g.cycle += (cycle - g.cycle) / 8
	}
	// Smoothed, so one slow commit on fast storage does not open a window.
	window := min(g.maxWait, g.cycle*3/4)
	if g.cycle < g.minCycle {
		window = 0
	}
	if g.testWindow > 0 {
		window = g.testWindow
	}
	if g.skip > 0 {
		window = 0
		g.skip--
	}
	g.target = min(g.sent+queued, auditFlusherMaxBatch)
	g.deadline = now.Add(window)
	g.recent, g.sent = [auditPipelineDepth]int{}, 0
}

// collect returns batch, extended from queue until it holds the target or the
// deadline passes. It returns at once when batch already holds the target or
// the deadline has passed. A wait that reaches the deadline turns waiting off
// for the next auditStrictGatherBackoff cycles.
func (g *auditStrictGather) collect(queue <-chan *auditBatchItem, batch []*auditBatchItem) []*auditBatchItem {
	if g == nil || len(batch) >= g.target {
		return batch
	}
	wait := time.Until(g.deadline)
	if wait <= 0 {
		return batch
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for len(batch) < g.target {
		select {
		case item := <-queue:
			batch = append(batch, item)
		case <-timer.C:
			g.skip = auditStrictGatherBackoff
			return batch
		}
	}
	return batch
}
