package faultstorage

import (
	"errors"
	"fmt"
)

// FaultPoint is one dependency call point of an operation: the Nth call
// (1-indexed, counted across the whole operation, transactions included) of
// Method. Enumerating every FaultPoint of an operation's fault-free call log
// faults each call it makes exactly once.
type FaultPoint struct {
	Method string
	Nth    int
}

func (p FaultPoint) String() string { return fmt.Sprintf("%s#%d", p.Method, p.Nth) }

// FaultPoints turns a call log into its fault points, in invocation order: one
// per call, numbered per method.
func FaultPoints(calls []CallRecord) []FaultPoint {
	seen := make(map[string]int)
	out := make([]FaultPoint, 0, len(calls))
	for _, c := range calls {
		seen[c.Method]++
		out = append(out, FaultPoint{Method: c.Method, Nth: seen[c.Method]})
	}
	return out
}

// World is one fresh, independent instance of the system under test: the
// wrapper its storage goes through and the operation to run against it. The
// operation must be deterministic for a given world, so the Nth call to a
// method in the baseline is the same call in every faulted trial.
type World[O any] struct {
	Storage *FaultyStorage
	Op      func() O
}

// Trial is the result of running the operation with one fault armed.
type Trial[O any] struct {
	Point FaultPoint
	Kind  FaultKind
	// Fired reports whether the armed fault actually fired. A trial whose
	// fault did not fire tested nothing; callers must treat it as a harness
	// error, never as a pass.
	Fired bool
	// Panicked holds the recovered value when the operation panicked (an
	// injected KindPanic that nothing recovered, or a panic of its own).
	Panicked any
	Outcome  O
}

// ErrTooManyFaultPoints is returned when the baseline makes more calls than
// the caller's bound allows. The enumeration is never truncated silently: a
// decision that grew new dependency calls must raise its bound on purpose.
var ErrTooManyFaultPoints = errors.New("faultstorage: baseline has more fault points than the bound")

// Baseline runs the operation of a fresh world with nothing armed and returns
// its outcome and its fault points (only the calls the operation itself made,
// not the world's setup calls).
func Baseline[O any](newWorld func() World[O], maxPoints int) (O, []FaultPoint, error) {
	w := newWorld()
	w.Storage.Arm(nil)
	before := len(w.Storage.Calls())
	out := w.Op()
	points := FaultPoints(w.Storage.Calls()[before:])
	if len(points) > maxPoints {
		return out, points, fmt.Errorf("%w: %d > %d", ErrTooManyFaultPoints, len(points), maxPoints)
	}
	return out, points, nil
}

// RunTrial runs the operation of a fresh world with exactly one fault armed
// (point, kind, err) and recovers a panic into Trial.Panicked.
func RunTrial[O any](newWorld func() World[O], point FaultPoint, kind FaultKind, err error) (tr Trial[O]) {
	w := newWorld()
	w.Storage.Arm(&FaultSpec{Method: point.Method, NthCall: point.Nth, Kind: kind, Err: err})
	tr.Point, tr.Kind = point, kind
	defer func() {
		tr.Fired = w.Storage.Fired()
		if r := recover(); r != nil {
			tr.Panicked = r
		}
	}()
	tr.Outcome = w.Op()
	return tr
}

// EnumerateFaultPoints runs the baseline, then one trial per (fault point,
// kind), each on a fresh world, and returns the baseline outcome, its points
// and every trial. The caller judges the outcomes; this only drives them.
func EnumerateFaultPoints[O any](newWorld func() World[O], kinds []FaultKind, maxPoints int, err error) (O, []FaultPoint, []Trial[O], error) {
	base, points, berr := Baseline(newWorld, maxPoints)
	if berr != nil {
		return base, points, nil, berr
	}
	trials := make([]Trial[O], 0, len(points)*len(kinds))
	for _, p := range points {
		for _, k := range kinds {
			trials = append(trials, RunTrial(newWorld, p, k, err))
		}
	}
	return base, points, trials, nil
}
