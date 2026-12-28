package interceptors

import (
	"container/list"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"github.com/keyorixhq/keyorix/internal/addrbudget"
	"github.com/keyorixhq/keyorix/internal/testutil/synctestfuzz"
)

// Virtual-time model check of the two in-memory gRPC limiters of rate_limit.go
// (SYNCTEST-HARNESS-1 follow-up): grpcRateLimiter (per-principal token bucket,
// idle-TTL sweep every grpcPrincipalLimiterSweepEvery requests) and the
// per-address failure budget (addrbudget.FailureLimiter behind
// globalGRPCTokenAuthFailureLimiter: refill, drop-when-refilled, LRU cap).
//
// Each limiter is driven through a small adapter (grpcLimiterSUT,
// grpcFailureSUT) and compared, step by step, with an independent integer
// model that never reads the clock: it advances by exactly the durations the
// schedule asks for. The code under test runs inside a testing/synctest bubble,
// so its time.Now is the bubble's and the production constants run unchanged.
//
// Checked after every step: the allow/deny decision of each call, and the
// number of tracked keys. That covers the window boundary (a token is there at
// exactly 1/rate, not at 1 ns less), refill capped at burst, the sweep
// boundary (an entry idle for exactly the TTL stays, one ns more goes) and cap
// eviction (the least recently used key goes and gets a full budget back).
//
// The planted-defect tests below put an off-by-one through the schedule's own
// clock input (the code under test is advanced 1 ns more or less than the
// model) and require the comparison to fail; production code is not edited.

const (
	glOpAllow = iota // one call for key Arg%glKeyCount
	glOpBurst        // Arg&0x0f+1 calls for key (Arg>>4)%glKeyCount
	glOpArm          // make the next call the one that sweeps (a no-op for the failure budget)
	glOpIdle
	glOpCount

	glMaxSteps = 32
	glKeyCount = 6

	glTokenNS = int64(time.Second) // model tokens are in ns of refill at one token per second

	// glBucketSlackNS: the per-principal bucket converts its token deficit to a
	// wait in floating point and truncates it to whole nanoseconds, so it admits
	// a call up to 1 ns before the token is due (observed: a bucket drained at t
	// admits at t+1s-1ns and refuses at t+1s-2ns). The model allows that slack
	// and no more (a deficit of exactly 1 ns is decided by float noise, so the
	// model follows the limiter there); the window seeds probe at 1s-2ns and 1s
	// for that reason. The failure
	// budget keeps its tokens in an exact comparison, so its model has no slack.
	glBucketSlackNS = int64(time.Nanosecond)
)

var glAdvances = []time.Duration{
	0,
	time.Nanosecond,
	500 * time.Millisecond,
	time.Second - 2*time.Nanosecond,
	time.Second,
	time.Second + time.Nanosecond,
	10*time.Second - time.Nanosecond,
	10 * time.Second,
	grpcPrincipalLimiterIdleTTL - time.Nanosecond,
	grpcPrincipalLimiterIdleTTL,
	grpcPrincipalLimiterIdleTTL + time.Nanosecond,
	2 * grpcPrincipalLimiterIdleTTL,
}

const (
	glAdvZero, glAdvTick, glAdvHalf, glAdvSecMinus, glAdvSec, glAdvSecPlus, glAdv10sMinus, glAdv10s, glAdvTTLMinus, glAdvTTL, glAdvTTLPlus, glAdv2TTL = 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11
)

// glSUT is what a limiter adapter offers the schedule runner.
type glSUT interface {
	Allow(key string) bool
	Tracked() int
	Arm()
}

// glModel is the independent model of the same limiter.
//
// Expect returns the model's verdict for a call. got is the limiter's own
// answer to the same call; a model uses it only to settle a decision it cannot
// make (see glBucketSlackNS), and then follows the limiter.
type glModel interface {
	Expect(key string, got bool) bool
	Tracked() int
	Arm()
	Advance(d time.Duration)
}

const (
	glRateBurst = 3 // the per-principal bucket under test: 1 request/s, burst 3
	glFailBurst = grpcTokenAuthFailureBurst
	glFailCap   = 4 // below glKeyCount, so cap eviction is reachable
)

func glKey(i int) string { return fmt.Sprintf("10.0.0.%d", i+1) }

// grpcLimiterSUT adapts grpcRateLimiter, built as GRPCRateLimitInterceptor
// builds it, at 1 request/s so a token takes exactly one second.
type grpcLimiterSUT struct{ rl *grpcRateLimiter }

func newGRPCLimiterSUT() *grpcLimiterSUT {
	return &grpcLimiterSUT{rl: &grpcRateLimiter{
		rps:      rate.Limit(1),
		burst:    glRateBurst,
		limiters: make(map[string]*grpcPrincipalBucket),
	}}
}

func (s *grpcLimiterSUT) Allow(key string) bool { return s.rl.allow(key) }

func (s *grpcLimiterSUT) Tracked() int {
	s.rl.mu.Lock()
	defer s.rl.mu.Unlock()
	return len(s.rl.limiters)
}

// Arm presets the request counter so the next call is the sweeping one.
func (s *grpcLimiterSUT) Arm() {
	s.rl.mu.Lock()
	defer s.rl.mu.Unlock()
	s.rl.requests = grpcPrincipalLimiterSweepEvery - 1
}

// grpcFailureSUT adapts the failure budget the gRPC auth path uses, at its
// production burst and refill but with a small key cap.
type grpcFailureSUT struct{ l *addrbudget.FailureLimiter }

func newGRPCFailureSUT() *grpcFailureSUT {
	return &grpcFailureSUT{l: addrbudget.NewFailureLimiter(glFailBurst, 1, glFailCap)}
}

func (s *grpcFailureSUT) Allow(key string) bool { return s.l.Record(key) }
func (s *grpcFailureSUT) Tracked() int          { return s.l.Len() }
func (s *grpcFailureSUT) Arm()                  {}

// glRateModel: a token bucket per key, a sweep when the call counter hits the
// multiple, idle strictly longer than the TTL goes.
type glRateModel struct {
	now  time.Time
	reqs uint64
	m    map[string]*glRateEntry
}

type glRateEntry struct {
	tokens int64
	last   time.Time
	seen   time.Time
}

func newGLRateModel(start time.Time) *glRateModel {
	return &glRateModel{now: start, m: map[string]*glRateEntry{}}
}

func (m *glRateModel) Advance(d time.Duration) { m.now = m.now.Add(d) }
func (m *glRateModel) Tracked() int            { return len(m.m) }
func (m *glRateModel) Arm()                    { m.reqs = grpcPrincipalLimiterSweepEvery - 1 }

func (m *glRateModel) Expect(key string, got bool) bool {
	m.reqs++
	if m.reqs%grpcPrincipalLimiterSweepEvery == 0 {
		for k, e := range m.m {
			if m.now.Sub(e.seen) > grpcPrincipalLimiterIdleTTL {
				delete(m.m, k)
			}
		}
	}
	e, ok := m.m[key]
	if !ok {
		e = &glRateEntry{tokens: glRateBurst * glTokenNS, last: m.now}
		m.m[key] = e
	}
	e.seen = m.now
	have := min(glRateBurst*glTokenNS, e.tokens+int64(m.now.Sub(e.last)))
	switch deficit := glTokenNS - have; {
	case deficit > glBucketSlackNS:
		return false // a refused call leaves the bucket as it was
	case deficit == glBucketSlackNS && !got:
		return false // exactly at the slack, floating-point noise decides: follow the limiter
	}
	e.tokens, e.last = have-glTokenNS, m.now
	return true
}

// glFailModel: the failure budget as an ordered slice, front = most recently used.
type glFailModel struct {
	now time.Time
	lru *list.List // of *glFailEntry
}

type glFailEntry struct {
	key    string
	tokens int64
	at     time.Time
}

func newGLFailModel(start time.Time) *glFailModel {
	return &glFailModel{now: start, lru: list.New()}
}

func (m *glFailModel) Advance(d time.Duration) { m.now = m.now.Add(d) }
func (m *glFailModel) Tracked() int            { return m.lru.Len() }
func (m *glFailModel) Arm()                    {}

func (m *glFailModel) Expect(key string, _ bool) bool {
	var el *list.Element
	for e := m.lru.Front(); e != nil; e = e.Next() {
		if e.Value.(*glFailEntry).key == key {
			el = e
			break
		}
	}
	if el != nil {
		m.lru.MoveToFront(el)
	} else {
		full := func(e *glFailEntry) bool {
			return e.tokens+int64(m.now.Sub(e.at)) >= glFailBurst*glTokenNS
		}
		for b := m.lru.Back(); b != nil && full(b.Value.(*glFailEntry)); b = m.lru.Back() {
			m.lru.Remove(b)
		}
		for m.lru.Len() >= glFailCap {
			m.lru.Remove(m.lru.Back())
		}
		el = m.lru.PushFront(&glFailEntry{key: key, tokens: glFailBurst * glTokenNS, at: m.now})
	}
	e := el.Value.(*glFailEntry)
	e.tokens = min(glFailBurst*glTokenNS, e.tokens+int64(m.now.Sub(e.at)))
	e.at = m.now
	if e.tokens < glTokenNS {
		return false
	}
	e.tokens -= glTokenNS
	return true
}

// glRun runs one schedule against sut and model and returns the first
// disagreement. It must run inside a bubble. sutSkew and modelSkew are added to
// every advance the schedule asks for, for the code under test and the model
// respectively: the planted-defect tests use them, the real runs pass zero.
func glRun(sut glSUT, model glModel, steps []synctestfuzz.Step, sutSkew, modelSkew time.Duration) error {
	call := func(si int, key string) error {
		got := sut.Allow(key)
		want := model.Expect(key, got)
		if got != want {
			return fmt.Errorf("step %d: call for %s: limiter says allow=%v, model says %v", si, key, got, want)
		}
		return nil
	}
	for si, s := range steps {
		switch s.Op {
		case glOpAllow:
			if err := call(si, glKey(int(s.Arg)%glKeyCount)); err != nil {
				return err
			}
		case glOpBurst:
			key := glKey(int(s.Arg>>4) % glKeyCount)
			for range int(s.Arg&0x0f) + 1 {
				if err := call(si, key); err != nil {
					return err
				}
			}
		case glOpArm:
			sut.Arm()
			model.Arm()
		case glOpIdle:
		}
		if got, want := sut.Tracked(), model.Tracked(); got != want {
			return fmt.Errorf("step %d: limiter tracks %d keys, model %d", si, got, want)
		}
		time.Sleep(s.Advance + sutSkew)
		model.Advance(s.Advance + modelSkew)
	}
	return nil
}

func glSteps(data []byte) []synctestfuzz.Step {
	return synctestfuzz.Decode(data, glOpCount, glMaxSteps, glAdvances)
}

// glRateSeeds are the hand-written schedules of the per-principal limiter
// (burst 3, one token per second, TTL 10 min).
func glRateSeeds() [][]byte {
	// burst arg: key 0 (high nibble), 5 calls (low nibble 4): three pass, two do not.
	const key0x5, key1x1, key2x1 = 0x04, 0x10, 0x20
	return [][]byte{
		// Window boundary: drained, 1 s - 2 ns later still refused, 2 ns more and one passes.
		synctestfuzz.Seed([3]byte{glOpBurst, key0x5, glAdvSecMinus}, [3]byte{glOpAllow, 0, glAdvTick}, [3]byte{glOpAllow, 0, glAdvZero}, [3]byte{glOpAllow, 0, glAdvSec}, [3]byte{glOpAllow, 0, glAdvZero}),
		// Refill is capped at burst: a long idle gives three tokens, not more.
		synctestfuzz.Seed([3]byte{glOpBurst, key0x5, glAdv2TTL}, [3]byte{glOpBurst, key0x5, glAdvZero}),
		// Partial refills add up: two half seconds make one token.
		synctestfuzz.Seed([3]byte{glOpBurst, key0x5, glAdvHalf}, [3]byte{glOpAllow, 0, glAdvHalf}, [3]byte{glOpAllow, 0, glAdvZero}, [3]byte{glOpAllow, 0, glAdvZero}),
		// Sweep boundary: key 0 idle for exactly the TTL stays, 1 ns more it goes.
		synctestfuzz.Seed([3]byte{glOpAllow, 0, glAdvTTL}, [3]byte{glOpArm, 0, glAdvZero}, [3]byte{glOpAllow, 1, glAdvTick}, [3]byte{glOpArm, 0, glAdvZero}, [3]byte{glOpAllow, 2, glAdvZero}),
		// A key idle for TTL - 1 ns is kept, and a call for it refreshes it.
		synctestfuzz.Seed([3]byte{glOpAllow, 0, glAdvTTLMinus}, [3]byte{glOpAllow, 0, glAdvTTLMinus}, [3]byte{glOpArm, 0, glAdvZero}, [3]byte{glOpAllow, 1, glAdvTTLPlus}, [3]byte{glOpArm, 0, glAdvZero}, [3]byte{glOpAllow, 2, glAdvZero}),
		// Eviction hands the budget back: a drained key idle past the TTL is swept and starts full.
		synctestfuzz.Seed([3]byte{glOpBurst, key0x5, glAdvTTLPlus}, [3]byte{glOpArm, 0, glAdvZero}, [3]byte{glOpAllow, 1, glAdvZero}, [3]byte{glOpBurst, key0x5, glAdvZero}),
		// Keys do not share a budget.
		synctestfuzz.Seed([3]byte{glOpBurst, key0x5, glAdvZero}, [3]byte{glOpBurst, key1x1 | 0x02, glAdvZero}, [3]byte{glOpBurst, key2x1 | 0x02, glAdvZero}),
	}
}

// glFailSeeds are the hand-written schedules of the failure budget (burst 10,
// one token per second, cap 4).
func glFailSeeds() [][]byte {
	const key0x12, key0x11, key1x2, key1x1 = 0x0b, 0x0a, 0x11, 0x10
	return [][]byte{
		// Window boundary: ten failures pass, the eleventh does not; 1 s - 1 ns later still not, 1 ns more and one does.
		synctestfuzz.Seed([3]byte{glOpBurst, key0x11, glAdvSecMinus}, [3]byte{glOpAllow, 0, glAdvTick}, [3]byte{glOpAllow, 0, glAdvZero}, [3]byte{glOpAllow, 0, glAdvZero}),
		// Refilled entries are dropped when a new key arrives: after 10 s key 0 is full again, so it is not kept.
		synctestfuzz.Seed([3]byte{glOpAllow, 0, glAdv10sMinus}, [3]byte{glOpAllow, 1, glAdvTick}, [3]byte{glOpAllow, 2, glAdvZero}),
		synctestfuzz.Seed([3]byte{glOpAllow, 0, glAdv10s}, [3]byte{glOpAllow, 1, glAdvZero}, [3]byte{glOpAllow, 2, glAdvZero}),
		// Cap eviction: a drained key 0 is the least recently used when the fifth key arrives and gets a full budget back.
		synctestfuzz.Seed([3]byte{glOpBurst, key0x12, glAdvZero}, [3]byte{glOpAllow, 1, glAdvZero}, [3]byte{glOpAllow, 2, glAdvZero}, [3]byte{glOpAllow, 3, glAdvZero}, [3]byte{glOpAllow, 4, glAdvZero}, [3]byte{glOpBurst, key0x12, glAdvZero}),
		// A call for a key moves it to the front, so the other key is the one evicted.
		synctestfuzz.Seed([3]byte{glOpBurst, key0x12, glAdvZero}, [3]byte{glOpBurst, key1x2, glAdvZero}, [3]byte{glOpAllow, 2, glAdvZero}, [3]byte{glOpAllow, 3, glAdvZero}, [3]byte{glOpAllow, 0, glAdvZero}, [3]byte{glOpAllow, 4, glAdvZero}, [3]byte{glOpBurst, key1x1, glAdvZero}, [3]byte{glOpBurst, key0x11, glAdvZero}),
		// Partial refill below the burst keeps the entry.
		synctestfuzz.Seed([3]byte{glOpBurst, key0x11, glAdvHalf}, [3]byte{glOpAllow, 1, glAdvSec}, [3]byte{glOpAllow, 2, glAdvSec}, [3]byte{glOpAllow, 3, glAdvSec}, [3]byte{glOpAllow, 4, glAdvZero}),
	}
}

type glCase struct {
	name  string
	sut   func() glSUT
	model func(time.Time) glModel
	seeds [][]byte
}

func glCases() []glCase {
	return []glCase{
		{"grpcRateLimiter", func() glSUT { return newGRPCLimiterSUT() }, func(t time.Time) glModel { return newGLRateModel(t) }, glRateSeeds()},
		{"grpcIPFailureLimiter", func() glSUT { return newGRPCFailureSUT() }, func(t time.Time) glModel { return newGLFailModel(t) }, glFailSeeds()},
	}
}

// glRandomSchedules is a fixed pseudo-random set, so every run checks the same
// inputs: the window boundary and the TTL boundary are common in the advances,
// and the arm op makes the sweep reachable.
func glRandomSchedules(n int) [][]byte {
	r := rand.New(rand.NewPCG(0x6b65, 0x796f))
	out := make([][]byte, n)
	for i := range out {
		b := make([]byte, 3*glMaxSteps)
		for j := range b {
			b[j] = byte(r.IntN(256))
		}
		out[i] = b
	}
	return out
}

func runGLSchedules(t *testing.T, c glCase, inputs [][]byte, sutSkew, modelSkew time.Duration) (caught int, first error) {
	t.Helper()
	for _, in := range inputs {
		steps := glSteps(in)
		var err error
		synctestfuzz.Run(t, func(*testing.T) {
			err = glRun(c.sut(), c.model(time.Now()), steps, sutSkew, modelSkew)
		})
		if err != nil {
			caught++
			if first == nil {
				first = err
			}
		}
	}
	return caught, first
}

func TestGRPCLimitersSynctestModel(t *testing.T) {
	for _, c := range glCases() {
		t.Run(c.name+"/seeds", func(t *testing.T) {
			if n, err := runGLSchedules(t, c, c.seeds, 0, 0); n != 0 {
				t.Fatalf("%d of %d hand-written schedules disagree with the model; first: %v", n, len(c.seeds), err)
			}
		})
		t.Run(c.name+"/random", func(t *testing.T) {
			in := glRandomSchedules(300)
			if n, err := runGLSchedules(t, c, in, 0, 0); n != 0 {
				t.Fatalf("%d of %d random schedules disagree with the model; first: %v", n, len(in), err)
			}
		})
	}
}

// The off-by-one is planted in the schedule's clock input: the limiter is
// advanced 1 ns more (or less) per step than the model believes. A model check
// that cannot see a one-nanosecond error at the window or TTL boundary would
// pass; these tests require it to fail, on the hand-written seeds alone.
func TestGRPCLimitersSynctestPlantedClockOffByOneIsCaught(t *testing.T) {
	for _, c := range glCases() {
		for _, skew := range []struct {
			name       string
			sut, model time.Duration
		}{
			{"limiter 1ns ahead", time.Nanosecond, 0},
			{"limiter 1ns behind", 0, time.Nanosecond},
		} {
			t.Run(c.name+"/"+skew.name, func(t *testing.T) {
				n, err := runGLSchedules(t, c, c.seeds, skew.sut, skew.model)
				if n == 0 {
					t.Fatal("no hand-written schedule noticed a 1 ns clock error: the boundary checks are vacuous")
				}
				t.Logf("%d of %d schedules caught it; first: %v", n, len(c.seeds), err)
			})
		}
	}
}
