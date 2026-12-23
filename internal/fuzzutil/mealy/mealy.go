// Package mealy learns a deterministic Mealy machine from a black-box system by
// active automata learning, and compares the learned machine with an intended
// one.
//
// It exists for AUTH-FSM-LEARN-1: the session state machine the auth API
// actually implements is learned through real HTTP calls
// (server/http/auth_fsm_learn_test.go) and diffed against a hand-written
// intended model, so states and transitions nobody wrote down show up as
// differences with a replayable input sequence. The package knows nothing
// about HTTP; a system under learning is anything that implements SUL.
//
// Algorithm: L* for Mealy machines (Shahbaz and Groz) with Rivest-Schapire
// counterexample processing, over a prefix-closed query cache. Chosen over TTT
// because the alphabets here are small (about a dozen symbols), a reset costs
// milliseconds, and an observation table is easy to audit: every state is an
// access word and every distinction is a recorded suffix. Equivalence queries
// are approximated (see EqConfig), so a learned machine is a lower bound on the
// real one, never a proof that nothing else exists.
package mealy

import (
	"errors"
	"fmt"
	"strings"
)

// Machine is a complete deterministic Mealy machine whose inputs and outputs
// are strings. Two machines are comparable when their Inputs are identical.
type Machine struct {
	Inputs []string
	Init   int
	Next   [][]int    // Next[state][input] is the successor state.
	Out    [][]string // Out[state][input] is the output of that transition.
	// Names optionally names states (intended models); StateName falls back
	// to "q<index>".
	Names []string
	// Source optionally records where each transition comes from, e.g. the
	// ADR sentence an intended transition was written from.
	Source [][]string
}

// NumStates returns the number of states.
func (m *Machine) NumStates() int { return len(m.Next) }

// StateName returns the name of state s.
func (m *Machine) StateName(s int) string {
	if s < len(m.Names) && m.Names[s] != "" {
		return m.Names[s]
	}
	return fmt.Sprintf("q%d", s)
}

// Validate reports a malformed machine: a wrong table shape or a successor
// outside the state range.
func (m *Machine) Validate() error {
	n := m.NumStates()
	if n == 0 {
		return errors.New("mealy: machine has no states")
	}
	if m.Init < 0 || m.Init >= n {
		return fmt.Errorf("mealy: initial state %d out of range", m.Init)
	}
	if len(m.Out) != n {
		return fmt.Errorf("mealy: %d output rows for %d states", len(m.Out), n)
	}
	for s := range n {
		if len(m.Next[s]) != len(m.Inputs) || len(m.Out[s]) != len(m.Inputs) {
			return fmt.Errorf("mealy: state %d has a row of the wrong width", s)
		}
		for a, t := range m.Next[s] {
			if t < 0 || t >= n {
				return fmt.Errorf("mealy: state %d input %q goes to %d, out of range", s, m.Inputs[a], t)
			}
		}
	}
	return nil
}

// Run feeds word from the initial state and returns one output per input and
// the state reached.
func (m *Machine) Run(word []int) ([]string, int) {
	return m.RunFrom(m.Init, word)
}

// RunFrom is Run from state s.
func (m *Machine) RunFrom(s int, word []int) ([]string, int) {
	outs := make([]string, len(word))
	for i, a := range word {
		outs[i] = m.Out[s][a]
		s = m.Next[s][a]
	}
	return outs, s
}

// SUL is a system under learning.
type SUL interface {
	// Query resets the system to its initial state, feeds word (indices into
	// the learner's input alphabet) and returns exactly one output per input.
	Query(word []int) ([]string, error)
}

// SULFunc adapts a function to SUL.
type SULFunc func(word []int) ([]string, error)

// Query calls f.
func (f SULFunc) Query(word []int) ([]string, error) { return f(word) }

// MachineSUL answers queries from a known machine (unit tests, replay).
func MachineSUL(m *Machine) SUL {
	return SULFunc(func(w []int) ([]string, error) {
		outs, _ := m.Run(w)
		return outs, nil
	})
}

// Words renders a word as symbol names joined by spaces ("<empty>" for the
// empty word). Reports use it so replay sequences are symbol names, not bytes.
func Words(inputs []string, word []int) string {
	if len(word) == 0 {
		return "<empty>"
	}
	parts := make([]string, len(word))
	for i, a := range word {
		parts[i] = inputs[a]
	}
	return strings.Join(parts, " ")
}

// ParseWord maps space-separated symbol names to a word.
func ParseWord(inputs []string, s string) ([]int, error) {
	idx := make(map[string]int, len(inputs))
	for i, in := range inputs {
		idx[in] = i
	}
	fields := strings.Fields(s)
	w := make([]int, len(fields))
	for i, f := range fields {
		a, ok := idx[f]
		if !ok {
			return nil, fmt.Errorf("mealy: unknown symbol %q", f)
		}
		w[i] = a
	}
	return w, nil
}

func concat(a, b []int) []int {
	w := make([]int, 0, len(a)+len(b))
	w = append(w, a...)
	return append(w, b...)
}

// accessWords returns a shortest access word for every state reachable from
// Init (nil for an unreachable state), found breadth-first in input order so
// the result is deterministic.
func accessWords(m *Machine) [][]int {
	acc := make([][]int, m.NumStates())
	seen := make([]bool, m.NumStates())
	seen[m.Init] = true
	acc[m.Init] = []int{}
	queue := []int{m.Init}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		for a := range m.Inputs {
			t := m.Next[s][a]
			if !seen[t] {
				seen[t] = true
				acc[t] = concat(acc[s], []int{a})
				queue = append(queue, t)
			}
		}
	}
	return acc
}
