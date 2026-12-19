package timeoracle

import (
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 6, 12, 10, 0, 0, 0, time.UTC)

const ttl = time.Minute

var edgeTable = []time.Duration{time.Nanosecond, time.Second, ttl - 1, ttl, ttl + 1, 2 * ttl}

// expiryRule: authorised for elapsed < ttl, refused at ttl (an open end).
func expiryRule(jumpSafe bool) Rule {
	return Rule{Name: "toy-expiry", Kind: KindExpiry, Config: "ttl", To: ttl, ToOpen: true, JumpSafe: jumpSafe}
}

// toy builds a subject whose decision is written by the caller from the clock.
func toy(rule Rule, decide func(c *Clock, created time.Time) bool) Subject {
	return Subject{Rule: rule, Create: func(_ testing.TB, c *Clock) func() bool {
		created := c.Now()
		return func() bool { return decide(c, created) }
	}}
}

func correct(c *Clock, created time.Time) bool { return c.Now().Sub(created) < ttl }

func TestBoundariesAcceptCorrectDecision(t *testing.T) {
	Require(t, Boundaries(t, t0, toy(expiryRule(false), correct)))
}

// The planted defects: each must be reported by the matching driver, naming
// the probe where it went wrong.
func TestBoundariesCatchPlantedWrongBoundary(t *testing.T) {
	offByOne := func(c *Clock, created time.Time) bool { return c.Now().Sub(created) <= ttl }
	vs := Boundaries(t, t0, toy(expiryRule(false), offByOne))
	if len(vs) != 1 || !strings.Contains(vs[0].Probe, "boundary 1m0s") {
		t.Fatalf("want exactly one violation at the open end, got %v", vs)
	}
	early := func(c *Clock, created time.Time) bool { return c.Now().Sub(created) < ttl-time.Nanosecond }
	vs = Boundaries(t, t0, toy(expiryRule(false), early))
	if len(vs) != 1 || vs[0].Want != "authorised" {
		t.Fatalf("a window one tick short must be reported as refusing too early, got %v", vs)
	}
}

func TestBoundariesCatchNeverExpires(t *testing.T) {
	forever := func(*Clock, time.Time) bool { return true }
	vs := Boundaries(t, t0, toy(expiryRule(false), forever))
	if len(vs) != 2 { // ttl and ttl+1
		t.Fatalf("a decision that never expires must fail at both probes past the end, got %v", vs)
	}
}

func TestBoundariesLockoutAndNotYetEdges(t *testing.T) {
	lock := Rule{Name: "toy-lockout", Kind: KindLockout, From: ttl, FromOpen: true, To: -1}
	ok := func(c *Clock, created time.Time) bool { return c.Now().Sub(created) > ttl }
	Require(t, Boundaries(t, t0, toy(lock, ok)))
	early := func(c *Clock, created time.Time) bool { return c.Now().Sub(created) >= ttl }
	if vs := Boundaries(t, t0, toy(lock, early)); len(vs) != 1 {
		t.Fatalf("a lockout released one tick early must be caught once, got %v", vs)
	}
	nbf := Rule{Name: "toy-nbf", Kind: KindNotYet, From: 10 * time.Second, To: ttl, ToOpen: true}
	window := func(c *Clock, created time.Time) bool {
		e := c.Now().Sub(created)
		return e >= 10*time.Second && e < ttl
	}
	Require(t, Boundaries(t, t0, toy(nbf, window)))
	noNBF := func(c *Clock, created time.Time) bool { return c.Now().Sub(created) < ttl }
	if vs := Boundaries(t, t0, toy(nbf, noNBF)); len(vs) == 0 {
		t.Fatal("a decision that ignores not-before must be caught")
	}
}

// A watermark-free decision reads the wall clock only, so a backward step
// brings an expired credential back. Only a JumpSafe rule calls that wrong.
func TestScheduleBackwardStepResurrection(t *testing.T) {
	steps := []Step{{StepAdvance, ttl + 1}, {StepProbe, 0}, {StepJump, -ttl}, {StepProbe, 0}}

	if vs := Schedule(t, t0, toy(expiryRule(true), correct), steps); len(vs) != 1 || !strings.Contains(vs[0].Probe, "stepped back") {
		t.Fatalf("a wall-clock-only decision must be caught resurrecting after a backward step, got %v", vs)
	}
	// The same decision against a rule that does not promise jump safety is
	// held to the wall clock only, and agrees with it.
	Require(t, Schedule(t, t0, toy(expiryRule(false), correct), steps))

	// A decision with a watermark never moves back.
	watermarked := Subject{Rule: expiryRule(true), Create: func(_ testing.TB, c *Clock) func() bool {
		created, high := c.Now(), c.Now()
		return func() bool {
			if c.Now().After(high) {
				high = c.Now()
			}
			return high.Sub(created) < ttl
		}
	}}
	Require(t, Schedule(t, t0, watermarked, steps))
	Require(t, Schedule(t, t0, watermarked, RandomSteps(1, 200, edgeTable)))
}

// A cache that serves its entry past the TTL is the same shape as an expiry
// that never fires; the schedule must see it on the wall clock alone.
func TestScheduleCatchesCacheServedPastTTL(t *testing.T) {
	cache := Rule{Name: "toy-cache", Kind: KindCache, To: ttl, ToOpen: true}
	stale := func(c *Clock, created time.Time) bool { return c.Now().Sub(created) < 2*ttl }
	steps := []Step{{StepAdvance, ttl - 1}, {StepProbe, 0}, {StepAdvance, 1}, {StepProbe, 0}}
	if vs := Schedule(t, t0, toy(cache, stale), steps); len(vs) != 1 || vs[0].Elapsed != ttl {
		t.Fatalf("want one violation at exactly the TTL, got %v", vs)
	}
}

func TestRandomStepsDeterministicAndBothDirections(t *testing.T) {
	a, b := RandomSteps(7, 100, edgeTable), RandomSteps(7, 100, edgeTable)
	back, probes := 0, 0
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("same seed produced different steps at %d", i)
		}
		if a[i].Kind == StepJump && a[i].D < 0 {
			back++
		}
		if a[i].Kind == StepProbe {
			probes++
		}
	}
	if back == 0 || probes != 100 {
		t.Fatalf("100 steps must hold backward jumps and a probe each, got back=%d probes=%d", back, probes)
	}
}

func TestIssuedExpiryCatchesMissingAndOutOfRange(t *testing.T) {
	hour := time.Hour
	if vs := IssuedExpiry("ok", t0, t0.Add(hour), true, hour); len(vs) != 0 {
		t.Fatalf("an expiry exactly at the requested TTL is fine, got %v", vs)
	}
	for name, vs := range map[string][]Violation{
		"missing":       IssuedExpiry("m", t0, time.Time{}, true, hour),
		"flag unset":    IssuedExpiry("f", t0, t0.Add(hour), false, hour),
		"born expired":  IssuedExpiry("b", t0, t0, true, hour),
		"beyond TTL":    IssuedExpiry("l", t0, t0.Add(hour+1), true, hour),
		"before issued": IssuedExpiry("p", t0, t0.Add(-hour), true, hour),
	} {
		if len(vs) != 1 {
			t.Errorf("%s: want one violation, got %v", name, vs)
		}
	}
}
