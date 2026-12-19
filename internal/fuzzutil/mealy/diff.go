package mealy

import (
	"fmt"
	"slices"
)

// Kind classifies a difference between a learned and an intended machine.
type Kind string

// Difference kinds. The transition kinds are decided by a Classifier, which
// knows what an accepted versus a refused output looks like for the system.
const (
	// ExtraTransition: the system accepts an input the intended model refuses.
	ExtraTransition Kind = "extra-transition"
	// MissingTransition: the system refuses an input the intended model accepts.
	MissingTransition Kind = "missing-transition"
	// DifferentOutput: both accept or both refuse, with different outputs.
	DifferentOutput Kind = "different-output"
	// ExtraState: a reachable learned state no intended state is equivalent to.
	ExtraState Kind = "extra-state"
	// MissingState: a reachable intended state no learned state is equivalent to.
	MissingState Kind = "missing-state"
)

// Classifier decides the kind of a transition whose outputs differ.
type Classifier func(intended, learned string) Kind

// Difference is one difference between a learned and an intended machine,
// with a shortest input word that shows it: the outputs differ on the last
// input of Word.
type Difference struct {
	Kind          Kind
	Word          []int
	Learned       string // learned output on the last input of Word
	Intended      string // intended output on the last input of Word
	IntendedState string // intended state before the last input
	LearnedState  string // learned state before the last input
	Source        string // provenance of that intended transition
	// Count is how many reachable state pairs show the same transition
	// difference (same input, outputs and intended source, so variants that
	// differ only in an unrelated counter fold into one); Word is the
	// shortest of them.
	Count int
}

// Diff compares learned with intended over the product of the two machines,
// explored breadth-first from the initial pair in input order, and returns the
// transition differences (one per input, output pair and intended source, with
// the shortest word) followed by the extra and missing states (each with an
// access word plus a shortest distinguishing suffix). Both machines must have
// identical Inputs. The order is deterministic. A nil classify reports every
// transition difference as DifferentOutput.
func Diff(learned, intended *Machine, classify Classifier) ([]Difference, error) {
	if !slices.Equal(learned.Inputs, intended.Inputs) {
		return nil, fmt.Errorf("mealy: machines have different input alphabets")
	}
	for _, m := range []*Machine{learned, intended} {
		if err := m.Validate(); err != nil {
			return nil, err
		}
	}
	diffs := transitionDiffs(learned, intended, classify)
	return append(diffs, stateDiffs(learned, intended)...), nil
}

// transitionDiffs walks the product machine breadth-first along agreeing
// transitions only and records every (pair, input) whose outputs differ,
// grouped as described on Difference. Each difference is therefore a first
// divergence: its word agrees on every input but the last.
func transitionDiffs(learned, intended *Machine, classify Classifier) []Difference {
	type pair struct{ l, i int }
	start := pair{learned.Init, intended.Init}
	words := map[pair][]int{start: {}}
	queue := []pair{start}
	var diffs []Difference
	index := map[string]int{}
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		for a := range learned.Inputs {
			lo, io := learned.Out[p.l][a], intended.Out[p.i][a]
			if lo != io {
				key := fmt.Sprintf("%d\x00%s\x00%s\x00%s", a, io, lo, source(intended, p.i, a))
				if j, ok := index[key]; ok {
					diffs[j].Count++
				} else {
					kind := DifferentOutput
					if classify != nil {
						kind = classify(io, lo)
					}
					index[key] = len(diffs)
					diffs = append(diffs, Difference{
						Kind: kind, Word: concat(words[p], []int{a}),
						Learned: lo, Intended: io,
						IntendedState: intended.StateName(p.i), LearnedState: learned.StateName(p.l),
						Source: source(intended, p.i, a), Count: 1,
					})
				}
				// Do not explore past a difference: after one, the two
				// machines are usually in unrelated states and every later
				// input would differ too, burying the root cause in
				// consequences. A pair reached by an agreeing path is still
				// explored.
				continue
			}
			q := pair{learned.Next[p.l][a], intended.Next[p.i][a]}
			if _, seen := words[q]; !seen {
				words[q] = concat(words[p], []int{a})
				queue = append(queue, q)
			}
		}
	}
	return diffs
}

func source(m *Machine, s, a int) string {
	if s < len(m.Source) && a < len(m.Source[s]) {
		return m.Source[s][a]
	}
	return ""
}

// stateDiffs reports the reachable states of either machine that have no
// equivalent (bisimilar) state in the other.
func stateDiffs(learned, intended *Machine) []Difference {
	class := bisimulationClasses(learned, intended)
	nl := learned.NumStates()
	inClass := func(c int, lo, hi int) bool {
		for s := lo; s < hi; s++ {
			if class[s] == c {
				return true
			}
		}
		return false
	}
	var diffs []Difference
	lAcc, iAcc := accessWords(learned), accessWords(intended)
	for s, acc := range lAcc {
		if acc == nil || inClass(class[s], nl, len(class)) {
			continue
		}
		_, other := intended.Run(acc)
		suffix := distinguish(learned, s, intended, other)
		d := Difference{Kind: ExtraState, Word: concat(acc, suffix), LearnedState: learned.StateName(s), IntendedState: intended.StateName(other), Count: 1}
		d.Learned, d.Intended = lastOutputs(learned, intended, d.Word)
		diffs = append(diffs, d)
	}
	for s, acc := range iAcc {
		if acc == nil || inClass(class[nl+s], 0, nl) {
			continue
		}
		_, other := learned.Run(acc)
		suffix := distinguish(learned, other, intended, s)
		d := Difference{Kind: MissingState, Word: concat(acc, suffix), LearnedState: learned.StateName(other), IntendedState: intended.StateName(s), Count: 1}
		d.Learned, d.Intended = lastOutputs(learned, intended, d.Word)
		diffs = append(diffs, d)
	}
	return diffs
}

func lastOutputs(learned, intended *Machine, w []int) (string, string) {
	if len(w) == 0 {
		return "", ""
	}
	lo, _ := learned.Run(w)
	io, _ := intended.Run(w)
	return lo[len(w)-1], io[len(w)-1]
}

// bisimulationClasses partitions the disjoint union of a (states 0..na-1) and
// b (states na..) into equivalence classes by Moore refinement: start from the
// output rows, split by successor classes until stable.
func bisimulationClasses(a, b *Machine) []int {
	na := a.NumStates()
	n := na + b.NumStates()
	next := func(s, x int) int {
		if s < na {
			return a.Next[s][x]
		}
		return na + b.Next[s-na][x]
	}
	out := func(s, x int) string {
		if s < na {
			return a.Out[s][x]
		}
		return b.Out[s-na][x]
	}
	class := make([]int, n)
	sig := func(s int, withSucc bool) string {
		k := fmt.Sprintf("%d|", class[s])
		for x := range a.Inputs {
			if withSucc {
				k += fmt.Sprintf("%d,", class[next(s, x)])
			} else {
				k += out(s, x) + "\x1f"
			}
		}
		return k
	}
	renumber := func(withSucc bool) int {
		ids := map[string]int{}
		nc := make([]int, n)
		for s := range n {
			k := sig(s, withSucc)
			id, ok := ids[k]
			if !ok {
				id = len(ids)
				ids[k] = id
			}
			nc[s] = id
		}
		copy(class, nc)
		return len(ids)
	}
	count := renumber(false)
	for {
		c := renumber(true)
		if c == count {
			return class
		}
		count = c
	}
}

// distinguish returns a shortest word on which a from state sa and b from
// state sb produce different outputs, or nil if they are equivalent.
func distinguish(a *Machine, sa int, b *Machine, sb int) []int {
	type pair struct{ a, b int }
	start := pair{sa, sb}
	words := map[pair][]int{start: {}}
	queue := []pair{start}
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		for x := range a.Inputs {
			if a.Out[p.a][x] != b.Out[p.b][x] {
				return concat(words[p], []int{x})
			}
			q := pair{a.Next[p.a][x], b.Next[p.b][x]}
			if _, seen := words[q]; !seen {
				words[q] = concat(words[p], []int{x})
				queue = append(queue, q)
			}
		}
	}
	return nil
}
