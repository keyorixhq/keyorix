package mealy

import (
	"errors"
	"math/rand/v2" // nosemgrep: go.lang.security.audit.crypto.math_random.math-random-used -- seeded PRNG for reproducible equivalence-test words in a learner harness, never used for secrets
	"slices"
	"strings"
)

// EqConfig approximates equivalence queries. A hypothesis is accepted when no
// test word below finds a difference, in this order: SeedWords, then the
// shortest witness of every difference between the hypothesis and Reference
// (so each difference the final diff reports has been replayed on the real
// system), then RandomWalks words made of a random state's access word plus a
// random suffix of 1..MaxWalkLen inputs.
type EqConfig struct {
	Seed        uint64
	RandomWalks int
	MaxWalkLen  int
	SeedWords   [][]int
	Reference   *Machine // optional intended model over the same inputs
}

// Config configures Learn.
type Config struct {
	Budget       Budget
	RecheckEvery int // see Oracle
	Eq           EqConfig
}

// Result is the outcome of a learning run. Hypothesis is the last hypothesis
// built (nil if the budget ran out before the first one).
type Result struct {
	Hypothesis *Machine
	// Access holds a shortest access word per hypothesis state.
	Access [][]int
	// Complete is true when the last equivalence round found no
	// counterexample; false means the run stopped early, see StopReason.
	Complete   bool
	StopReason string
	Rounds     int // equivalence rounds
	Suffixes   int // distinguishing suffixes in the final table
	Stats      Stats
	Nondet     *NondeterminismError
	Oracle     *Oracle // the query cache, for replaying reported words
}

type learner struct {
	o      *Oracle
	inputs []string
	S      [][]int        // access words; S[0] is the empty word
	E      [][]int        // distinguishing suffixes
	rows   map[string]int // row signature of an S element -> its index
}

func newLearner(o *Oracle, inputs []string) *learner {
	l := &learner{o: o, inputs: inputs, S: [][]int{{}}, rows: map[string]int{}}
	for a := range inputs {
		l.E = append(l.E, []int{a})
	}
	return l
}

// row is the signature of u: the outputs of each suffix in E after u.
func (l *learner) row(u []int) (string, error) {
	var b strings.Builder
	for _, e := range l.E {
		outs, err := l.o.Query(concat(u, e))
		if err != nil {
			return "", err
		}
		for _, x := range outs[len(u):] {
			b.WriteString(x)
			b.WriteByte(0x1f)
		}
		b.WriteByte(0x1e)
	}
	return b.String(), nil
}

// close recomputes every row and adds a one-letter extension of S whose row
// is new until the table is closed. S rows stay pairwise distinct (a new
// element is only added with a new row), which is what makes the table
// consistent without a separate consistency check.
func (l *learner) close() error {
	l.rows = map[string]int{}
	for i, s := range l.S {
		r, err := l.row(s)
		if err != nil {
			return err
		}
		// A new suffix can only split rows, never merge them, so S rows
		// stay distinct; a collision here would be a learner bug.
		if _, dup := l.rows[r]; dup {
			return errors.New("mealy: internal error: two access words share a row")
		}
		l.rows[r] = i
	}
	for i := 0; i < len(l.S); i++ {
		for a := range l.inputs {
			ext := concat(l.S[i], []int{a})
			r, err := l.row(ext)
			if err != nil {
				return err
			}
			if _, ok := l.rows[r]; !ok {
				l.rows[r] = len(l.S)
				l.S = append(l.S, ext)
			}
		}
	}
	return nil
}

func (l *learner) hypothesis() (*Machine, error) {
	n := len(l.S)
	m := &Machine{Inputs: l.inputs, Next: make([][]int, n), Out: make([][]string, n)}
	for i, s := range l.S {
		m.Next[i] = make([]int, len(l.inputs))
		m.Out[i] = make([]string, len(l.inputs))
		for a := range l.inputs {
			ext := concat(s, []int{a})
			r, err := l.row(ext)
			if err != nil {
				return nil, err
			}
			m.Next[i][a] = l.rows[r]
			outs, err := l.o.Query(ext)
			if err != nil {
				return nil, err
			}
			m.Out[i][a] = outs[len(s)]
		}
	}
	return m, nil
}

// refine processes counterexample ce by Rivest-Schapire: binary-search the
// split point i where replacing the prefix ce[:i] by its hypothesis access
// word stops reproducing the system's answer, and add the suffix after it to
// E. If that suffix is already known (no progress possible that way), every
// suffix of ce is added instead (Maler-Pnueli), which always splits a row.
func (l *learner) refine(h *Machine, ce []int) error {
	// hypMatches(i): the system, started from the access word of the
	// hypothesis state reached by ce[:i], answers ce[i:] as the hypothesis
	// does from that state. False at 0 (ce is a counterexample), true at
	// len(ce) (empty suffix).
	hypMatches := func(i int) (bool, error) {
		_, st := h.Run(ce[:i])
		u := l.S[st]
		outs, err := l.o.Query(concat(u, ce[i:]))
		if err != nil {
			return false, err
		}
		hypOut, _ := h.RunFrom(st, ce[i:])
		return slices.Equal(outs[len(u):], hypOut), nil
	}
	lo, hi := 0, len(ce)
	for hi-lo > 1 {
		mid := (lo + hi) / 2
		ok, err := hypMatches(mid)
		if err != nil {
			return err
		}
		if ok {
			hi = mid
		} else {
			lo = mid
		}
	}
	v := slices.Clone(ce[hi:])
	if len(v) > 0 && !l.hasSuffix(v) {
		l.E = append(l.E, v)
		return nil
	}
	added := false
	for i := 1; i < len(ce); i++ {
		if s := ce[i:]; !l.hasSuffix(s) {
			l.E = append(l.E, slices.Clone(s))
			added = true
		}
	}
	if !added {
		return errors.New("mealy: internal error: counterexample adds no suffix")
	}
	return nil
}

func (l *learner) hasSuffix(v []int) bool {
	for _, e := range l.E {
		if slices.Equal(e, v) {
			return true
		}
	}
	return false
}

// findCounterexample runs the EqConfig test words against h and returns the
// first one the system answers differently, or nil.
func findCounterexample(o *Oracle, h *Machine, access [][]int, cfg EqConfig, rng *rand.Rand) ([]int, error) {
	check := func(w []int) ([]int, error) {
		outs, err := o.Query(w)
		if err != nil {
			return nil, err
		}
		if hyp, _ := h.Run(w); !slices.Equal(hyp, outs) {
			return w, nil
		}
		return nil, nil
	}
	for _, w := range cfg.SeedWords {
		if ce, err := check(w); ce != nil || err != nil {
			return ce, err
		}
	}
	if cfg.Reference != nil {
		for _, d := range transitionDiffs(h, cfg.Reference, nil) {
			if ce, err := check(d.Word); ce != nil || err != nil {
				return ce, err
			}
		}
	}
	if cfg.MaxWalkLen > 0 {
		for range cfg.RandomWalks {
			st := rng.IntN(len(access))
			w := slices.Clone(access[st])
			for range 1 + rng.IntN(cfg.MaxWalkLen) {
				w = append(w, rng.IntN(len(h.Inputs)))
			}
			if ce, err := check(w); ce != nil || err != nil {
				return ce, err
			}
		}
	}
	return nil, nil
}

// maxRefinePerCounterexample bounds how often one counterexample is fed back
// before it is considered resolved; each refinement adds a suffix, so this is
// a safety net against a learner bug, not a tuning knob.
const maxRefinePerCounterexample = 64

// Learn learns sul over inputs. It always returns a Result; a stop on the
// budget, the wall-clock cap or nondeterminism is reported in it (Complete
// false, StopReason, Nondet), never as a panic or an endless loop. The error
// is non-nil only for a SUL failure or an internal inconsistency.
func Learn(sul SUL, inputs []string, cfg Config) (*Result, error) {
	o := NewOracle(sul, cfg.Budget, cfg.RecheckEvery)
	l := newLearner(o, inputs)
	res := &Result{Oracle: o}
	rng := rand.New(rand.NewPCG(cfg.Eq.Seed, 0x6d65616c79)) // #nosec G404 -- deterministic test-word generator, not a secret
	finish := func(err error) (*Result, error) {
		res.Stats = o.Stats
		res.Suffixes = len(l.E)
		var nd *NondeterminismError
		switch {
		case err == nil:
			return res, nil
		case errors.Is(err, ErrBudget):
			res.StopReason = "query budget or wall-clock cap exhausted"
			return res, nil
		case errors.As(err, &nd):
			res.Nondet = nd
			res.StopReason = "nondeterminism detected"
			return res, nil
		default:
			return res, err
		}
	}
	for {
		if err := l.close(); err != nil {
			return finish(err)
		}
		h, err := l.hypothesis()
		if err != nil {
			return finish(err)
		}
		res.Hypothesis, res.Access = h, slices.Clone(l.S)
		res.Rounds++
		ce, err := findCounterexample(o, h, l.S, cfg.Eq, rng)
		if err != nil {
			return finish(err)
		}
		if ce == nil {
			res.Complete = true
			return finish(nil)
		}
		for range maxRefinePerCounterexample {
			if err := l.refine(h, ce); err != nil {
				return finish(err)
			}
			if err := l.close(); err != nil {
				return finish(err)
			}
			if h, err = l.hypothesis(); err != nil {
				return finish(err)
			}
			res.Hypothesis, res.Access = h, slices.Clone(l.S)
			outs, err := o.Query(ce)
			if err != nil {
				return finish(err)
			}
			if hyp, _ := h.Run(ce); slices.Equal(hyp, outs) {
				break
			}
		}
	}
}
