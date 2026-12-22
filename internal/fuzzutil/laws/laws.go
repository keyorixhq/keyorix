// Package laws is a model-free law runner for operation sequences.
//
// A law says two operation sequences must be indistinguishable under an
// observation function ("grant then revoke equals no grant", "applying the same
// idempotent request twice equals once", "independent operations commute").
// No shadow model of the system is needed: the system under test is its own
// reference, run twice from a clean state on the two sides of the law.
//
// A check runs  base ++ lhs ++ tail  and  base ++ rhs ++ tail  from a reset
// state and compares the observation of both. base is the fuzzer-chosen prefix
// that puts the system in an arbitrary state, tail is a fuzzer-chosen suffix
// that probes "every later decision". On a mismatch the runner shrinks base and
// tail (one-step delta debugging) and reports the shortest failing sequence it
// found.
//
// Congruence laws ("observationally equal states stay equal") first require
// the two sides to be equal WITHOUT the tail; only then is the tail compared.
// A pair that is already distinguishable without the tail is not a congruence
// violation (another law owns it) and is reported as not applied.
//
// The package knows nothing about Keyorix: operations are opaque (Kind, A, B, C)
// tuples that the adapter in the test file interprets.
package laws

import (
	"fmt"
	"slices"
	"strings"
)

// Op is one abstract operation. Kind names it, A/B/C are small integer
// arguments the adapter maps onto principals, secrets, projects, values.
type Op struct {
	Kind    string
	A, B, C int
}

func (o Op) String() string { return fmt.Sprintf("%s(%d,%d,%d)", o.Kind, o.A, o.B, o.C) }

// Format renders a sequence as "a -> b -> c" ("(empty)" for none).
func Format(ops []Op) string {
	if len(ops) == 0 {
		return "(empty)"
	}
	parts := make([]string, len(ops))
	for i, o := range ops {
		parts[i] = o.String()
	}
	return strings.Join(parts, " -> ")
}

// System is the adapter the runner drives. Reset must return the system to the
// same logical baseline every time; Apply must be total (an operation that does
// not apply to the current state is a no-op or a recorded refusal, never a
// panic) so that shrinking can delete arbitrary steps.
type System struct {
	Reset func()
	Apply func(Op)
}

// Observation canonicalises the logical state into a string. Everything the
// law must NOT distinguish (version counters, ids, timestamps) is masked here.
type Observation func() string

// Params are the fuzzer-chosen arguments of a law instance (which principal,
// which secret, which value).
type Params struct{ A, B, C, D int }

// Law builds the two sides of one instance. ok=false means the params do not
// describe a valid instance (e.g. two "different" secrets that coincide).
type Law struct {
	Name       string
	Pair       func(p Params) (lhs, rhs []Op, ok bool)
	Congruence bool
}

// Failure is a law violation with its shortest known failing sequence.
type Failure struct {
	Law            string
	Base, Tail     []Op
	Lhs, Rhs       []Op
	LhsObs, RhsObs string
	Runs           int  // system runs spent, shrinking included
	Unstable       bool // the mismatch did not reproduce: the observation itself is nondeterministic
}

func (f *Failure) String() string {
	kind := "LAW VIOLATION"
	if f.Unstable {
		kind = "UNSTABLE OBSERVATION"
	}
	return fmt.Sprintf("%s %q\n  base: %s\n  lhs:  %s\n  rhs:  %s\n  tail: %s\n  lhs observed: %s\n  rhs observed: %s\n  runs: %d",
		kind, f.Law, Format(f.Base), Format(f.Lhs), Format(f.Rhs), Format(f.Tail), f.LhsObs, f.RhsObs, f.Runs)
}

// Len is the failing sequence length of the longer side.
func (f *Failure) Len() int {
	return len(f.Base) + len(f.Tail) + max(len(f.Lhs), len(f.Rhs))
}

// ShrinkBudget bounds the system runs spent shrinking one failure.
const ShrinkBudget = 400

// Check runs one law instance. applied=false when the instance was not
// meaningful (Pair refused it, or a congruence precondition did not hold);
// a nil failure with applied=true means the law held.
func Check(sys System, obs Observation, law Law, base, tail []Op, p Params) (fail *Failure, applied bool) {
	lhs, rhs, ok := law.Pair(p)
	if !ok {
		return nil, false
	}
	runs := 0
	run := func(seq []Op) string {
		runs++
		sys.Reset()
		for _, o := range seq {
			sys.Apply(o)
		}
		return obs()
	}
	cat := func(parts ...[]Op) []Op {
		var out []Op
		for _, s := range parts {
			out = append(out, s...)
		}
		return out
	}
	// differs: (mismatch, precondition-held, lhs obs, rhs obs).
	differs := func(b, t []Op) (bool, bool, string, string) {
		if law.Congruence {
			l0, r0 := run(cat(b, lhs)), run(cat(b, rhs))
			if l0 != r0 {
				return false, false, l0, r0
			}
		}
		l, r := run(cat(b, lhs, t)), run(cat(b, rhs, t))
		return l != r, true, l, r
	}

	bad, held, l, r := differs(base, tail)
	if !held {
		return nil, false
	}
	if !bad {
		return nil, true
	}
	f := &Failure{Law: law.Name, Lhs: lhs, Rhs: rhs}
	if again, _, _, _ := differs(base, tail); !again {
		f.Base, f.Tail, f.LhsObs, f.RhsObs, f.Runs, f.Unstable = base, tail, l, r, runs, true
		return f, true
	}

	curB, curT := slices.Clone(base), slices.Clone(tail)
	for progressed := true; progressed && runs < ShrinkBudget; {
		progressed = false
		for i := 0; i < len(curB) && runs < ShrinkBudget; {
			cand := slices.Delete(slices.Clone(curB), i, i+1)
			if m, h, _, _ := differs(cand, curT); m && h {
				curB, progressed = cand, true
				continue
			}
			i++
		}
		for i := 0; i < len(curT) && runs < ShrinkBudget; {
			cand := slices.Delete(slices.Clone(curT), i, i+1)
			if m, h, _, _ := differs(curB, cand); m && h {
				curT, progressed = cand, true
				continue
			}
			i++
		}
	}
	_, _, l, r = differs(curB, curT)
	f.Base, f.Tail, f.LhsObs, f.RhsObs, f.Runs = curB, curT, l, r, runs
	return f, true
}
