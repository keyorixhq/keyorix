// Code generated from internal/fuzzutil/guard.go by TestStdkitMirror (internal/fuzzutil/stdkit_mirror_test.go); DO NOT EDIT.
// Edit the source and run: go test ./internal/fuzzutil -run '^TestStdkitMirror$' -update-stdkit
// SPDX-License-Identifier: LicenseRef-Keyorix-LICENSE-1-pending

// Package fuzzutil holds small shared helpers for fuzz targets. It is imported
// only from _test.go files. It intentionally does not import "testing" — Guard
// takes a fatalf callback (pass t.Fatalf) — so nothing here can leak the testing
// dependency into a non-test build.
package fuzzutil

import (
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

// GuardTimeout is the per-input wall-clock budget for a guarded call. It is scaled
// up under the race detector (guardTimeoutScale, set in guard_race.go): -race
// instruments every memory access and slows execution ~10-20x, so the native 3s
// budget would false-trip on ordinary inputs during a `go test -race` pass.
var GuardTimeout = 3 * time.Second * time.Duration(guardTimeoutScale)

// Guard runs fn with a wall-clock deadline. If fn exceeds GuardTimeout — a hang,
// or a memory-amplification/decompression bomb that would otherwise balloon
// until the fuzz rig's cgroup OOM-kills the process (see the fuzz units'
// MemoryMax) — Guard reports it via fatalf (pass t.Fatalf) so the fuzzer saves
// the input as a reproducer, instead of the worker stalling or being killed with
// no attribution. A panic in fn propagates and is recorded by the fuzzer
// natively. label names the call under test, e.g. "timestamp.Parse".
//
// On timeout the goroutine running fn is left to finish on its own (it cannot be
// cancelled mid-call); the fuzzer stops at the recorded failure, and the rig's
// memory cap bounds any runaway allocation in the meantime.
//
// fn runs on a pooled runner goroutine and the deadline uses a pooled timer, so a
// call that finishes in time costs two channel handoffs instead of a goroutine,
// a channel and a 3s timer that stays live until it fires. fatalf is still called
// on the caller's goroutine, and a runner whose fn hung is never reused.
func Guard(fatalf func(format string, args ...any), label string, fn func()) {
	r := getRunner()
	r.start()
	r.work <- fn

	timeout := GuardTimeout
	t := getTimer(timeout)
	select {
	case <-r.done:
		putTimer(t)
		putRunner(r)
	case <-t.C:
		putTimer(t)
		// Deadline miss. Before calling it a hang, ask whether the PROCESS was frozen
		// (see stall.go): if a third or more of the window was a freeze the input did not
		// cause, give the call one more full timeout after recovery. The window start is
		// reconstructed from the timeout so the hot path above pays nothing for it.
		start := time.Now().Add(-timeout)
		frozen := min(frozenSinceFn(start), timeout)
		grace, why := graceFor(start, timeout, frozen)
		if grace {
			g := time.NewTimer(timeout)
			select {
			case <-r.done:
				g.Stop()
				putRunner(r) // fn returned, so the runner is reusable whatever the verdict
				ok, elapsed, fz, sig := settle(start, timeout, frozenSinceFn)
				if ok {
					StallsRecovered.Add(1)
					noteExcused(label, timeout, elapsed, fz, sig)
					return
				}
				fatalf("%s exceeded %s — possible amplification or hang (%s; frozen %s)", label, timeout, sig, fz.Round(time.Millisecond))
				return
			case <-g.C:
				why = fmt.Sprintf("still unreturned after a further %s", timeout)
			}
		}
		// Abandon the runner: closing work ends its loop once the hung fn
		// returns (done is buffered, so its final send cannot block).
		r.abandon()
		r.stop()
		fatalf("%s exceeded %s — possible amplification or hang (waited %s, process frozen %s: %s)",
			label, timeout, time.Since(start).Round(time.Millisecond), frozen.Round(time.Millisecond), why)
	}
}

// abandonedRunning counts guarded fns that Guard gave up on (deadline and any
// grace missed) and that have NOT returned yet: incremented when Guard abandons
// the call, decremented by the runner when that fn finally returns.
var abandonedRunning atomic.Int64

// AbandonedRunning reports how many abandoned guarded fns are still running in
// this process. A caller that holds a resource across a guarded fn (resguard's
// measure lock) can tell that the fn holding it may never return, whether it took
// the resource before or after Guard gave up on it.
func AbandonedRunning() int64 { return abandonedRunning.Load() }

// Prime builds Guard's one-time per-process state now: the stall monitor and
// pooled runners and timers. A cost oracle (resguard.New) calls it before its first
// measured input, so that setup is not charged to whichever input happens to make
// the process's first Guard call (INV-FUZZUTIL-first-guard-call-allocates-nothing-extra).
// It pools TWO runners and timers: sync.Pool keeps the first Put in the calling
// P's private slot, which a Get on another P cannot reach, and the second in the
// shared slot, which any P can steal. Each fuzz input runs on a fresh goroutine
// that may land on another P than the one Prime ran on. Safe to call more than
// once; later calls reuse what is pooled.
func Prime() {
	startStallMonitor()
	r1, r2 := getRunner(), getRunner()
	putRunner(r1)
	putRunner(r2)
	t1, t2 := getTimer(GuardTimeout), getTimer(GuardTimeout)
	putTimer(t1)
	putTimer(t2)
}

// runnerCore is what the runner goroutine references; runner (the handle callers
// hold and the pool stores) is separate so that a handle dropped by the pool can
// be collected, which triggers a cleanup that ends the goroutine.
type runnerCore struct {
	work chan func()
	done chan struct{}
	once sync.Once

	// mu guards returned/abandoned, the abandonedRunning bookkeeping of the call
	// in flight (see abandon).
	mu        sync.Mutex
	returned  bool
	abandoned bool
}

// start resets the in-flight bookkeeping before a call is handed to the runner,
// so a deadline that fires before the runner even picks the call up still counts.
func (c *runnerCore) start() {
	c.mu.Lock()
	c.returned = false
	c.mu.Unlock()
}

func (c *runnerCore) stop() { c.once.Do(func() { close(c.work) }) }

// abandon marks the in-flight fn as abandoned and counts it in abandonedRunning,
// unless it already returned. mu makes the mark and the runner's "returned" check
// one decision, so the gauge is never incremented for a fn that has already been
// accounted as returned (which would leave it above zero forever).
func (c *runnerCore) abandon() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.returned {
		c.abandoned = true
		abandonedRunning.Add(1)
	}
}

// fnReturned is called by the runner after each fn; it undoes abandon's count.
func (c *runnerCore) fnReturned() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.abandoned {
		c.abandoned = false
		abandonedRunning.Add(-1)
	}
	c.returned = true
}

// runner executes guarded calls one at a time on a long-lived goroutine.
type runner struct{ *runnerCore }

var runnerPool sync.Pool

func getRunner() *runner {
	if r, ok := runnerPool.Get().(*runner); ok {
		return r
	}
	startStallMonitor() // before the first guarded call, so its window is already recorded
	c := &runnerCore{work: make(chan func()), done: make(chan struct{}, 1)}
	go func() {
		for fn := range c.work {
			fn()
			c.fnReturned()
			c.done <- struct{}{}
		}
	}()
	r := &runner{c}
	runtime.AddCleanup(r, (*runnerCore).stop, c)
	return r
}

func putRunner(r *runner) { runnerPool.Put(r) }

var timerPool sync.Pool

func getTimer(d time.Duration) *time.Timer {
	if t, ok := timerPool.Get().(*time.Timer); ok {
		t.Reset(d)
		return t
	}
	return time.NewTimer(d)
}

func putTimer(t *time.Timer) {
	t.Stop()
	timerPool.Put(t)
}
