// Package timeoracle is a general virtual-time oracle for time-bound decisions
// (ORACLE-TIME-1, docs/fuzzing/time-oracle.md): session and token expiry,
// lease windows, lockout and backoff windows, cache TTLs, replay windows.
//
// A decision is described once, as a Rule: the window of time after its
// creation step during which it authorises (or, for a lockout, the window
// during which it refuses), with the exact edge semantics of that decision. A
// Subject wires a real decision to a Rule: Create performs the creation step
// against an injected Clock, and returns the function that asks the decision
// at the clock's current reading. Two drivers check the decision against the
// Rule's model:
//
//   - Boundaries creates a fresh subject per probe and asks it one nanosecond
//     before, at, and one nanosecond after every edge of the rule.
//   - Schedule runs one subject through a sequence of Advance (real time
//     passes), Jump (the wall clock moves, real time does not) and Probe steps.
//
// The properties checked, in Rule terms: a decision outside its window never
// authorises (expired, not yet valid, still locked, replayed inside the
// window); a decision inside the window always authorises; and, for a rule
// marked JumpSafe, a decision already observed expired is never authorised
// again after the wall clock is stepped backwards.
//
// The package reads no clock itself: Clock is a plain value the caller feeds
// to the component's injected `now`, so it works with a fake clock and inside
// a testing/synctest bubble alike. Test-only: nothing outside *_test.go files
// may import it.
package timeoracle

import (
	"fmt"
	"math/rand/v2" // nosemgrep: go.lang.security.audit.crypto.math_random.math-random-used -- seeded PRNG for reproducible step schedules in a test oracle, never used for secrets
	"testing"
	"time"
)

// Kind names the sort of decision a Rule models. It selects nothing in the
// checker (the interval does); it labels reports and the coverage table.
type Kind string

const (
	KindExpiry   Kind = "expiry"    // authorises until an instant
	KindNotYet   Kind = "not-yet"   // refuses until an instant, then authorises until expiry
	KindCache    Kind = "cache"     // a cached answer is served only for its TTL
	KindBackoff  Kind = "backoff"   // refuses until a wait has passed
	KindLockout  Kind = "lockout"   // refuses while a counted window is open
	KindReplay   Kind = "replay"    // refuses a repeat inside the replay window
	KindLeaseTTL Kind = "lease-ttl" // a lease is renewable until its TTL
)

// Rule is one decision's validity window, in time elapsed since its creation
// step. The decision authorises when elapsed lies in the interval
// [From, To] with each end open or closed as stated; To < 0 means no upper
// end. Durations come from the configuration under test, never from the
// implementation's own constants copied into the table.
type Rule struct {
	Name     string
	Kind     Kind
	Config   string // the setting (or constant) the window comes from, for the coverage table
	From     time.Duration
	FromOpen bool // the instant From itself does not authorise
	To       time.Duration
	ToOpen   bool // the instant To itself does not authorise
	// JumpSafe says the decision is documented to survive a backward wall
	// clock step: once it has been observed refusing past its end, it must keep
	// refusing. A rule that is not JumpSafe is checked against the wall clock
	// only.
	JumpSafe bool
}

// Contains reports whether elapsed lies in the rule's authorising window.
func (r Rule) Contains(elapsed time.Duration) bool {
	// A rule with no not-before bound (From 0, closed) has no lower end: a
	// wall clock stepped to before the creation instant is not "not yet valid",
	// the decision has no such concept.
	if r.From != 0 || r.FromOpen {
		if elapsed < r.From || (r.FromOpen && elapsed == r.From) {
			return false
		}
	}
	if r.To < 0 {
		return true
	}
	return elapsed < r.To || (!r.ToOpen && elapsed == r.To)
}

// Edges are the instants where the rule's verdict can change.
func (r Rule) Edges() []time.Duration {
	edges := []time.Duration{}
	if r.From > 0 {
		edges = append(edges, r.From)
	}
	if r.To >= 0 {
		edges = append(edges, r.To)
	}
	return edges
}

// Clock is the injectable time source of one subject. Wall is what the
// component reads through its `now`; Real is how much time has truly passed
// since Start. Advance moves both. Jump moves only Wall, which is what an NTP
// step or a VM restore does.
type Clock struct {
	Start time.Time
	// OnAdvance, when set, is called with every Advance; a subject running
	// inside a testing/synctest bubble sets it to time.Sleep so the bubble's
	// fake clock moves with the oracle's.
	OnAdvance func(d time.Duration)
	wall      time.Time
	real      time.Duration
}

// NewClock returns a clock reading start.
func NewClock(start time.Time) *Clock { return &Clock{Start: start, wall: start} }

// Now is the reading to hand to the component under test.
func (c *Clock) Now() time.Time { return c.wall }

// Advance lets d of real time pass; d must not be negative.
func (c *Clock) Advance(d time.Duration) {
	if d < 0 {
		panic("timeoracle: Advance with a negative duration; use Jump")
	}
	c.wall = c.wall.Add(d)
	c.real += d
	if c.OnAdvance != nil {
		c.OnAdvance(d)
	}
}

// Jump moves the wall clock by d (negative = backwards) without real time
// passing.
func (c *Clock) Jump(d time.Duration) { c.wall = c.wall.Add(d) }

// Real is the true elapsed time since Start.
func (c *Clock) Real() time.Duration { return c.real }

// Subject binds a real decision to a Rule. Create is called with a clock
// reading the creation instant; it performs the creation step against that
// clock and returns Decide, which asks the decision at the clock's current
// reading (true = authorised, or for lockout and replay rules, true = the
// attempt is accepted).
type Subject struct {
	Rule   Rule
	Create func(t testing.TB, c *Clock) (decide func() bool)
	// Isolate, when set, runs each probe (Create, the advances, Decide) inside
	// f; a bubble-driven subject wraps f in synctest.Test so every probe gets
	// a fresh fake clock. The t passed to f is the one Create must use.
	Isolate func(t testing.TB, f func(t testing.TB))
}

// Violation is one disagreement between the decision and the model.
type Violation struct {
	Rule    string
	Probe   string
	Elapsed time.Duration // wall elapsed at the probe
	Real    time.Duration // true elapsed at the probe
	Got     bool
	Want    string
}

func (v Violation) String() string {
	return fmt.Sprintf("%s: %s: at wall elapsed %v (real %v) the decision answered %v, want %s",
		v.Rule, v.Probe, v.Elapsed, v.Real, v.Got, v.Want)
}

// StepKind selects a Schedule step.
type StepKind int

const (
	StepAdvance StepKind = iota // real time passes by D
	StepJump                    // wall clock moves by D (may be negative)
	StepProbe                   // ask the decision
)

// Step is one entry of a Schedule.
type Step struct {
	Kind StepKind
	D    time.Duration
}

// Boundaries probes every edge of s.Rule at edge-1ns, edge and edge+1ns, each
// on a fresh subject, plus the creation instant itself.
func Boundaries(t testing.TB, start time.Time, s Subject) []Violation {
	t.Helper()
	probes := []time.Duration{0}
	for _, e := range s.Rule.Edges() {
		probes = append(probes, e-1, e, e+1)
	}
	var out []Violation
	for _, at := range probes {
		if at < 0 {
			continue
		}
		s.isolate(t, func(t testing.TB) {
			c := NewClock(start)
			if s.Isolate != nil {
				c.OnAdvance = time.Sleep
			}
			decide := s.Create(t, c)
			c.Advance(at)
			got := decide()
			if want := s.Rule.Contains(at); got != want {
				out = append(out, Violation{s.Rule.Name, fmt.Sprintf("boundary %v", at), at, at, got, wantText(want)})
			}
		})
	}
	return out
}

func (s Subject) isolate(t testing.TB, f func(t testing.TB)) {
	if s.Isolate == nil {
		f(t)
		return
	}
	s.Isolate(t, f)
}

// IssuedExpiry checks the creation step of a credential rather than a later
// probe: a credential issued at issued, to live at most maxTTL, must carry an
// expiry (hasExpiry), and it must lie after issued and no later than
// issued+maxTTL. A credential with no usable expiry is one that authorises at
// every later instant.
func IssuedExpiry(name string, issued, expiry time.Time, hasExpiry bool, maxTTL time.Duration) []Violation {
	switch {
	case !hasExpiry || expiry.IsZero():
		return []Violation{{name, "issue", 0, 0, true, "an error, or a credential with an expiry (none was carried)"}}
	case !expiry.After(issued):
		return []Violation{{name, "issue", expiry.Sub(issued), 0, true, "an error (the credential is born expired)"}}
	case expiry.After(issued.Add(maxTTL)):
		return []Violation{{name, "issue", expiry.Sub(issued), 0, true, fmt.Sprintf("an expiry within the requested %v", maxTTL)}}
	}
	return nil
}

// Schedule runs one subject through steps and checks every Probe. The subject
// must answer Decide without changing its own state (a read), so that probing
// does not move the decision it is probing.
//
// Expectations at a probe, with wall = elapsed on the wall clock:
//   - a rule that is not JumpSafe must answer exactly Contains(wall);
//   - a JumpSafe rule reads a clock that never runs backwards: it must answer
//     exactly Contains(max(wall, highest wall elapsed seen at an earlier
//     probe)). So a credential observed expired stays refused after the wall
//     clock is stepped back, and one not yet valid is not made valid by a
//     step back either way round.
func Schedule(t testing.TB, start time.Time, s Subject, steps []Step) []Violation {
	t.Helper()
	c := NewClock(start)
	decide := s.Create(t, c)
	var out []Violation
	var high time.Duration // highest wall elapsed seen at a probe
	for i, st := range steps {
		switch st.Kind {
		case StepAdvance:
			c.Advance(st.D)
		case StepJump:
			c.Jump(st.D)
		case StepProbe:
			wall := c.Now().Sub(c.Start)
			eff := wall
			if s.Rule.JumpSafe {
				eff = max(wall, high)
				high = eff
			}
			want := s.Rule.Contains(eff)
			if got := decide(); got != want {
				probe := fmt.Sprintf("step %d", i)
				if s.Rule.JumpSafe && eff != wall {
					probe += fmt.Sprintf(" (wall clock stepped back from %v)", eff)
				}
				out = append(out, Violation{s.Rule.Name, probe, wall, c.Real(), got, wantText(want)})
			}
		}
	}
	return out
}

// RandomSteps returns n steps drawn deterministically from seed: advances and
// jumps (forward and backward) chosen from table, each followed by a probe.
// Put the rule's own edges, plus and minus a tick, in table so that a short
// schedule lands on them.
func RandomSteps(seed uint64, n int, table []time.Duration) []Step {
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)) // #nosec G404 -- deterministic, seed-reproducible step schedule for a test oracle, not security-sensitive
	steps := make([]Step, 0, 2*n)
	for range n {
		d := table[r.IntN(len(table))]
		if r.IntN(3) == 0 {
			if r.IntN(2) == 0 {
				d = -d
			}
			steps = append(steps, Step{Kind: StepJump, D: d})
		} else {
			steps = append(steps, Step{Kind: StepAdvance, D: d})
		}
		steps = append(steps, Step{Kind: StepProbe})
	}
	return steps
}

// Require fails t with every violation.
func Require(t testing.TB, vs []Violation) {
	t.Helper()
	for _, v := range vs {
		t.Error(v.String())
	}
}

func wantText(authorised bool) string {
	if authorised {
		return "authorised"
	}
	return "refused"
}

// WithoutBackwardJumps drops the steps that move the wall clock backwards, for
// a decision whose documented contract does not cover them. Dropping them is
// a statement about that decision's contract and belongs next to its wiring,
// with the reason; it is never a default.
func WithoutBackwardJumps(steps []Step) []Step {
	out := make([]Step, 0, len(steps))
	for _, s := range steps {
		if s.Kind == StepJump && s.D < 0 {
			continue
		}
		out = append(out, s)
	}
	return out
}
