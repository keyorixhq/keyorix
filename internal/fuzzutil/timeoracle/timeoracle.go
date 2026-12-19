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
	"math/rand/v2"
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
	wall  time.Time
	real  time.Duration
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
		c := NewClock(start)
		decide := s.Create(t, c)
		c.Advance(at)
		got := decide()
		if want := s.Rule.Contains(at); got != want {
			out = append(out, Violation{s.Rule.Name, fmt.Sprintf("boundary %v", at), at, at, got, wantText(want)})
		}
	}
	return out
}

// Schedule runs one subject through steps and checks every Probe. The subject
// must answer Decide without changing its own state (a read), so that probing
// does not move the decision it is probing.
//
// Expectations at a probe, with wall = elapsed on the wall clock and real =
// true elapsed time:
//   - a rule that is not JumpSafe must answer exactly Contains(wall);
//   - a JumpSafe rule must answer false when wall is outside the window, and
//     true when both wall and real are inside it; and once a probe has seen
//     real elapsed time past the window's end refused, it must keep refusing
//     (the clock step cannot resurrect it).
func Schedule(t testing.TB, start time.Time, s Subject, steps []Step) []Violation {
	t.Helper()
	c := NewClock(start)
	decide := s.Create(t, c)
	var out []Violation
	sawExpired := false
	for i, st := range steps {
		switch st.Kind {
		case StepAdvance:
			c.Advance(st.D)
		case StepJump:
			c.Jump(st.D)
		case StepProbe:
			wall := c.Now().Sub(c.Start)
			inWall, inReal := s.Rule.Contains(wall), s.Rule.Contains(c.Real())
			got := decide()
			probe := fmt.Sprintf("step %d", i)
			switch {
			case !s.Rule.JumpSafe:
				if got != inWall {
					out = append(out, Violation{s.Rule.Name, probe, wall, c.Real(), got, wantText(inWall)})
				}
			case !inWall && got:
				out = append(out, Violation{s.Rule.Name, probe, wall, c.Real(), got, "refused (wall clock outside the window)"})
			case inWall && inReal && !got:
				out = append(out, Violation{s.Rule.Name, probe, wall, c.Real(), got, "authorised (inside the window by wall and real time)"})
			case sawExpired && got:
				out = append(out, Violation{s.Rule.Name, probe, wall, c.Real(), got, "refused (already observed past its end; the wall clock stepped back)"})
			}
			if s.Rule.JumpSafe && s.Rule.To >= 0 && c.Real() >= s.Rule.To && !got && !s.Rule.Contains(c.Real()) {
				sawExpired = true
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
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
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
