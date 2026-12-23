package core

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/keyorixhq/keyorix/internal/testutil/synctestfuzz"
)

// FuzzLastUsedCoalescerSchedule is a virtual-time harness (SYNCTEST-HARNESS-1,
// docs/fuzzing/synctest-virtual-time.md) for the last-used coalescer: its
// 30 s timer, the 20 s background flush timeout, the 1 s..60 s backoff and the
// Stop latch. Each input decodes to a schedule of record / burst / store-mode
// change / explicit flush / concurrent flush / Stop steps with bounded
// virtual-time advances, run inside a testing/synctest bubble. The coalescer,
// its timers and the fake store are all created inside the bubble, and the
// coalescer's default clock (time.Now) is the bubble's, so no clock seam is
// needed. The unit tests this replaces in spirit (last_used_coalescer*_test.go)
// shorten the intervals and poll with require.Eventually; here the production
// intervals run unchanged, at no real-time cost.
//
// Oracles, against an independent model of what was recorded and written:
//
//   - every write is of a stamp that was recorded for that key, at or before
//     the moment it is written, and successful writes of one key never go
//     backwards (flushSem's "never out of order" claim);
//   - staleness: once the store has been healthy for two minutes (past any
//     backoff and flush timeout a failure could have left), a stamp recorded at
//     t is in the store by t + 2*interval, unless a stamp was dropped over the
//     cap meanwhile (an allowed loss) or Stop was called;
//   - pending never exceeds maxKeys;
//   - Stop with a healthy store writes every stamp recorded before it (when
//     nothing was dropped), a second Stop writes nothing, and no write starts
//     after Stop returns, checked across a long virtual sleep
//     (INV-CORE-last-used-stop-latches-shut; the fake store honours
//     cancellation, so the invariant's one exception does not apply);
//   - no goroutine leak or deadlock: synctest fails the input if a timer or
//     flush goroutine is still blocked when the schedule ends, and
//     synctestfuzz.Run's watchdog turns a real-time hang (a goroutine stuck on
//     the coalescer's mutex while another waits for virtual time) into a crash.
//
// Backoff jitter reads crypto/rand (jitterN), so a schedule's exact timing can
// differ between replays; no oracle depends on where in [d/2, d] the backoff
// lands.
//
// New and unmeasured: declared at low priority in targets.d until the
// pre-registered pve01 comparison (docs/fuzzing/synctest-preregistration.md)
// has run.
func FuzzLastUsedCoalescerSchedule(f *testing.F) {
	for _, s := range luSchedSeeds() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		steps := synctestfuzz.Decode(data, luOpCount, luMaxSteps, luAdvances)
		synctestfuzz.Run(t, func(t *testing.T) {
			if err := runLastUsedSchedule(steps, nil); err != nil {
				t.Fatal(err)
			}
		})
	})
}

const (
	luOpRecord = iota
	luOpMode
	luOpFlush
	luOpFlushAsync
	luOpStop
	luOpBurst
	luOpIdle
	luOpCount

	luMaxSteps = 32
	luMaxKeys  = 4 // below luKeyCount, so the cap and drops are reachable
	luKeyCount = 6

	// luSlowWrite exceeds the 20 s background flush timeout, so a slow store
	// fails background flushes and succeeds only for an unbounded explicit one.
	luSlowWrite = 25 * time.Second
	// luSettle: after the store turns healthy, a write already in flight ends
	// within luSlowWrite, its failure sets a backoff of at most 60 s, so two
	// minutes covers it with margin.
	luSettle = 2 * time.Minute
)

var luAdvances = []time.Duration{
	0,
	time.Nanosecond,
	time.Second,
	5 * time.Second,
	20 * time.Second,
	30*time.Second - time.Nanosecond,
	30 * time.Second,
	31 * time.Second,
	time.Minute,
	2 * time.Minute,
	10 * time.Minute,
}

type luStoreMode int

const (
	luHealthy luStoreMode = iota
	luFailing
	luSlow
)

var errLUStoreDown = errors.New("synctest fake store: down")

func luKey(i int) lastUsedKey {
	kinds := []lastUsedKind{lastUsedPAT, lastUsedMachineCredential, lastUsedSession}
	return lastUsedKey{kind: kinds[i%len(kinds)], id: uint(i + 1)}
}

// luStore is the fake GREATEST store plus the model's view of every write.
// Its mutex is never held across a sleep.
type luStore struct {
	mu           sync.Mutex
	mode         luStoreMode
	healthyAt    time.Time // when mode last became healthy
	col          map[lastUsedKey]time.Time
	lastOK       map[lastUsedKey]time.Time // newest successfully written stamp per key
	okLog        map[lastUsedKey][]luWrite // every successful write, in order
	recorded     map[lastUsedKey]map[time.Time]bool
	starts       int       // write calls started (batch or single)
	stopReturn   time.Time // when Stop returned; zero before
	stopped      bool
	err          error  // first oracle violation seen inside a write
	plantedWrite func() // planted-defect hook, called at the start of every write; nil in the harness
}

func (s *luStore) fail(format string, args ...any) {
	if s.err == nil {
		s.err = fmt.Errorf(format, args...)
	}
}

func (s *luStore) begin(entries []lastUsedEntry) luStoreMode {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	s.starts++
	if s.stopped && !now.Before(s.stopReturn) {
		s.fail("a write started at %s, after Stop returned at %s", now.UTC(), s.stopReturn.UTC())
	}
	for _, e := range entries {
		if !s.recorded[e.key][e.at] {
			s.fail("write of key %v at %s, which was never recorded for that key", e.key, e.at.UTC())
		}
		if e.at.After(now) {
			s.fail("write of key %v at %s is in the future (now %s)", e.key, e.at.UTC(), now.UTC())
		}
	}
	return s.mode
}

func (s *luStore) apply(ctx context.Context, entries []lastUsedEntry) error {
	mode := s.begin(entries)
	if s.plantedWrite != nil {
		s.plantedWrite()
	}
	switch mode {
	case luFailing:
		return errLUStoreDown
	case luSlow:
		select {
		case <-time.After(luSlowWrite):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range entries {
		if prev, ok := s.lastOK[e.key]; ok && e.at.Before(prev) {
			s.fail("key %v written at %s after it was already written at %s: two flushes wrote it out of order", e.key, e.at.UTC(), prev.UTC())
		}
		s.lastOK[e.key] = e.at
		s.okLog[e.key] = append(s.okLog[e.key], luWrite{when: time.Now(), at: e.at})
		if cur, ok := s.col[e.key]; !ok || cur.Before(e.at) {
			s.col[e.key] = e.at
		}
	}
	return nil
}

type luWrite struct{ when, at time.Time }

// writtenBy reports whether a stamp of k at or after at was successfully
// written no later than by. The caller holds s.mu.
func (s *luStore) writtenBy(k lastUsedKey, at, by time.Time) bool {
	for _, w := range s.okLog[k] {
		if !w.at.Before(at) && !w.when.After(by) {
			return true
		}
	}
	return false
}

type luObligation struct {
	key      lastUsedKey
	at       time.Time
	deadline time.Time
	dropped  uint64
}

// runLastUsedSchedule runs one schedule and returns the first oracle
// violation. It must run inside a bubble. plant, when non-nil, is called on
// the fresh coalescer and store before the schedule starts (the planted-defect
// tests use it); the harness passes nil.
func runLastUsedSchedule(steps []synctestfuzz.Step, plant func(*lastUsedCoalescer, *luStore)) error {
	st := &luStore{
		healthyAt: time.Now(),
		col:       map[lastUsedKey]time.Time{},
		lastOK:    map[lastUsedKey]time.Time{},
		okLog:     map[lastUsedKey][]luWrite{},
		recorded:  map[lastUsedKey]map[time.Time]bool{},
	}
	a := newLastUsedCoalescer(lastUsedFlushInterval, luMaxKeys)
	a.write = func(ctx context.Context, k lastUsedKey, at time.Time) error {
		return st.apply(ctx, []lastUsedEntry{{k, at}})
	}
	a.writeBatch = st.apply
	if plant != nil {
		plant(a, st)
	}

	var (
		wg          sync.WaitGroup
		obligations []luObligation
		stopCalled  bool
		lastBefore  = map[lastUsedKey]time.Time{} // newest stamp recorded before Stop
	)
	storeErr := func() error {
		st.mu.Lock()
		defer st.mu.Unlock()
		return st.err
	}
	record := func(i int) {
		k, now := luKey(i), time.Now()
		st.mu.Lock()
		if st.recorded[k] == nil {
			st.recorded[k] = map[time.Time]bool{}
		}
		st.recorded[k][now] = true
		healthy := st.mode == luHealthy && !now.Before(st.healthyAt.Add(luSettle))
		st.mu.Unlock()
		dropped := a.droppedCount()
		a.record(k, now)
		if stopCalled {
			return
		}
		lastBefore[k] = now
		if healthy {
			obligations = append(obligations, luObligation{k, now, now.Add(2*lastUsedFlushInterval + time.Second), dropped})
		}
	}
	checkObligations := func() error {
		synctest.Wait()
		now := time.Now()
		keep := obligations[:0]
		for _, o := range obligations {
			if now.Before(o.deadline) {
				keep = append(keep, o)
				continue
			}
			if a.droppedCount() != o.dropped {
				continue // a drop over the cap is an allowed loss
			}
			st.mu.Lock()
			ok := st.writtenBy(o.key, o.at, o.deadline)
			got := st.col[o.key]
			st.mu.Unlock()
			if !ok {
				return fmt.Errorf("staleness: key %v recorded at %s with the store healthy was not written by %s (stored now: %s)",
					o.key, o.at.UTC(), o.deadline.UTC(), got.UTC())
			}
		}
		obligations = keep
		if n := a.pendingLen(); n > luMaxKeys {
			return fmt.Errorf("pending holds %d keys, above maxKeys %d", n, luMaxKeys)
		}
		return storeErr()
	}
	stop := func() error {
		if stopCalled {
			st.mu.Lock()
			before := st.starts
			st.mu.Unlock()
			a.Stop(context.Background())
			st.mu.Lock()
			after := st.starts
			st.mu.Unlock()
			if after != before {
				return fmt.Errorf("a second Stop started %d write(s)", after-before)
			}
			return nil
		}
		stopCalled, obligations = true, nil
		st.mu.Lock()
		healthy := st.mode == luHealthy
		st.mu.Unlock()
		dropped := a.droppedCount()
		a.Stop(context.Background())
		st.mu.Lock()
		st.stopped, st.stopReturn = true, time.Now()
		st.mu.Unlock()
		if healthy && dropped == 0 && a.droppedCount() == 0 {
			st.mu.Lock()
			defer st.mu.Unlock()
			for k, at := range lastBefore {
				if got, ok := st.col[k]; !ok || got.Before(at) {
					return fmt.Errorf("Stop with a healthy store returned, but key %v recorded at %s is not written (stored %s, present %v)", k, at.UTC(), got.UTC(), ok)
				}
			}
		}
		return nil
	}

	for si, s := range steps {
		if err := checkObligations(); err != nil {
			return fmt.Errorf("step %d: %w", si, err)
		}
		switch s.Op {
		case luOpRecord:
			record(int(s.Arg) % luKeyCount)
		case luOpBurst:
			for i := range int(s.Arg)%luKeyCount + 1 {
				record((int(s.Arg>>4) + i) % luKeyCount)
			}
		case luOpMode:
			m := luStoreMode(int(s.Arg) % 3)
			st.mu.Lock()
			if m == luHealthy && st.mode != luHealthy {
				st.healthyAt = time.Now()
			}
			if m != luHealthy {
				obligations = nil // the store is no longer healthy: no staleness promise
			}
			st.mode = m
			st.mu.Unlock()
		case luOpFlush:
			ctx, cancel := context.Background(), context.CancelFunc(func() {})
			if s.Arg&1 == 1 {
				ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
			}
			a.flush(ctx)
			cancel()
		case luOpFlushAsync:
			d := time.Duration(int(s.Arg)%4+1) * 10 * time.Second
			wg.Go(func() {
				ctx, cancel := context.WithTimeout(context.Background(), d)
				defer cancel()
				a.flush(ctx)
			})
		case luOpStop:
			if err := stop(); err != nil {
				return fmt.Errorf("step %d: %w", si, err)
			}
		case luOpIdle:
		}
		time.Sleep(s.Advance)
	}
	if err := checkObligations(); err != nil {
		return fmt.Errorf("end: %w", err)
	}
	// Every schedule ends with a healthy store and a Stop, then a long sleep:
	// no write may start after Stop returned, and the bubble must be empty
	// once the harness's own goroutines are done.
	st.mu.Lock()
	if st.mode != luHealthy {
		st.mode, st.healthyAt = luHealthy, time.Now()
	}
	st.mu.Unlock()
	if err := stop(); err != nil {
		return fmt.Errorf("final stop: %w", err)
	}
	if err := stop(); err != nil {
		return fmt.Errorf("final stop (idempotency): %w", err)
	}
	wg.Wait()
	time.Sleep(10 * time.Minute)
	synctest.Wait()
	return storeErr()
}

// luSchedSeeds restates the coalescer unit-test scenarios as schedules: each
// triple is (op, arg, advance index).
func luSchedSeeds() [][]byte {
	const (
		advZero, advTick, advSec, adv5s, adv20s, adv30sMinusTick, adv30s, adv31s, advMin, adv2m, adv10m = 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10
		healthy, failing, slow                                                                          = 0, 1, 2
	)
	return [][]byte{
		// TestLastUsed_TimerFlushesWithinInterval: one use, written by the timer.
		synctestfuzz.Seed([3]byte{luOpIdle, 0, adv2m}, [3]byte{luOpRecord, 0, adv30sMinusTick}, [3]byte{luOpIdle, 0, advTick}, [3]byte{luOpIdle, 0, advMin}),
		// FailedWriteIsRetried: store down, then healthy; the stamp lands after the backoff.
		synctestfuzz.Seed([3]byte{luOpMode, failing, advZero}, [3]byte{luOpRecord, 1, adv31s}, [3]byte{luOpMode, healthy, adv2m}, [3]byte{luOpRecord, 2, advMin}, [3]byte{luOpIdle, 0, adv10m}),
		// MaxPendingFlushesEarly + drops over the cap.
		synctestfuzz.Seed([3]byte{luOpIdle, 0, adv2m}, [3]byte{luOpBurst, 5, advZero}, [3]byte{luOpBurst, 0x25, advSec}, [3]byte{luOpIdle, 0, advMin}),
		// Overload: periodic flush respects backoff; success resets it.
		synctestfuzz.Seed([3]byte{luOpMode, failing, advZero}, [3]byte{luOpRecord, 0, adv30s}, [3]byte{luOpRecord, 1, adv30s}, [3]byte{luOpRecord, 2, advMin}, [3]byte{luOpMode, healthy, adv2m}, [3]byte{luOpRecord, 3, advMin}, [3]byte{luOpIdle, 0, advMin}),
		// Stop tests: a slow store, a background flush cancelled by Stop, the final flush, a second Stop.
		synctestfuzz.Seed([3]byte{luOpMode, slow, advZero}, [3]byte{luOpRecord, 0, adv31s}, [3]byte{luOpMode, healthy, adv5s}, [3]byte{luOpStop, 0, advSec}, [3]byte{luOpStop, 0, advZero}, [3]byte{luOpRecord, 1, adv10m}),
		// Stop race: concurrent explicit flushes around a Stop while the store is slow.
		synctestfuzz.Seed([3]byte{luOpRecord, 0, advZero}, [3]byte{luOpMode, slow, advZero}, [3]byte{luOpFlushAsync, 3, advSec}, [3]byte{luOpFlushAsync, 0, advZero}, [3]byte{luOpFlush, 1, advZero}, [3]byte{luOpMode, healthy, advZero}, [3]byte{luOpStop, 0, advZero}),
		// A use arriving while the timer's flush is writing.
		synctestfuzz.Seed([3]byte{luOpRecord, 0, adv31s}, [3]byte{luOpRecord, 1, adv31s}, [3]byte{luOpRecord, 2, advZero}),
		// Explicit flush on a slow store with no deadline succeeds; with 5 s it gives up.
		synctestfuzz.Seed([3]byte{luOpMode, slow, advZero}, [3]byte{luOpRecord, 4, advZero}, [3]byte{luOpFlush, 0, advZero}, [3]byte{luOpRecord, 5, advZero}, [3]byte{luOpFlush, 1, adv30s}),
	}
}
