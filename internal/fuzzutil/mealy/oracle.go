package mealy

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// ErrBudget is returned once the query budget or the wall-clock cap is spent.
var ErrBudget = errors.New("mealy: query budget or wall-clock cap exhausted")

// Budget bounds a learning run. A zero field means no bound on that axis.
type Budget struct {
	MaxQueries int       // executed queries (resets), cache hits excluded
	Deadline   time.Time // wall-clock cap
}

// NondeterminismError reports a word the system answered differently on two
// executions. The learner assumes a deterministic machine, so it stops at the
// first one instead of learning from contradictory data.
type NondeterminismError struct {
	Word []int
	// Observed holds every distinct output sequence seen for Word, first
	// observation first, with how many executions produced it.
	Observed []Observation
}

// Observation is one distinct answer to a repeated query.
type Observation struct {
	Outputs []string
	Count   int
}

func (e *NondeterminismError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "mealy: nondeterministic system: %d distinct answers to one word of length %d", len(e.Observed), len(e.Word))
	return b.String()
}

// Stats counts what a run cost.
type Stats struct {
	Queries   int           // executed queries (each one a reset)
	Symbols   int           // inputs fed across executed queries
	CacheHits int           // queries answered from the cache
	Rechecks  int           // deliberate repeat executions
	QueryTime time.Duration // time spent inside SUL.Query
}

// Oracle answers membership queries through a prefix-closed cache. Every
// execution re-observes the outputs of the cached prefixes it passes through,
// so nondeterminism on a shared prefix is detected for free; every
// RecheckEvery-th execution is additionally repeated whole.
type Oracle struct {
	sul          SUL
	budget       Budget
	recheckEvery int
	root         *cacheNode
	Stats        Stats
	now          func() time.Time
}

type cacheNode struct {
	out  string // output of the input that leads into this node
	kids map[int]*cacheNode
}

// NewOracle wraps sul. recheckEvery <= 0 disables whole-query repeats.
func NewOracle(sul SUL, budget Budget, recheckEvery int) *Oracle {
	return &Oracle{sul: sul, budget: budget, recheckEvery: recheckEvery, root: &cacheNode{}, now: time.Now}
}

// Cached returns the cached outputs of word, if every prefix is cached.
func (o *Oracle) Cached(word []int) ([]string, bool) {
	n := o.root
	outs := make([]string, 0, len(word))
	for _, a := range word {
		k, ok := n.kids[a]
		if !ok {
			return nil, false
		}
		outs = append(outs, k.out)
		n = k
	}
	return outs, true
}

// Query returns the system's outputs for word, executing it only when the
// cache cannot answer.
func (o *Oracle) Query(word []int) ([]string, error) {
	if outs, ok := o.Cached(word); ok {
		o.Stats.CacheHits++
		return outs, nil
	}
	outs, err := o.exec(word)
	if err != nil {
		return nil, err
	}
	if o.recheckEvery > 0 && o.Stats.Queries%o.recheckEvery == 0 {
		o.Stats.Rechecks++
		again, err := o.exec(word)
		if err != nil {
			return nil, err
		}
		if !slices.Equal(outs, again) {
			return nil, o.characterize(word, outs, again)
		}
	}
	if err := o.insert(word, outs); err != nil {
		return nil, err
	}
	return outs, nil
}

func (o *Oracle) exec(word []int) ([]string, error) {
	if o.budget.MaxQueries > 0 && o.Stats.Queries >= o.budget.MaxQueries {
		return nil, ErrBudget
	}
	if !o.budget.Deadline.IsZero() && !o.now().Before(o.budget.Deadline) {
		return nil, ErrBudget
	}
	return o.run(word)
}

// run executes word without the budget check (characterize uses it so a
// nondeterminism report is complete even when the budget is spent).
func (o *Oracle) run(word []int) ([]string, error) {
	start := o.now()
	outs, err := o.sul.Query(word)
	o.Stats.QueryTime += o.now().Sub(start)
	o.Stats.Queries++
	o.Stats.Symbols += len(word)
	if err != nil {
		return nil, fmt.Errorf("mealy: query of length %d: %w", len(word), err)
	}
	if len(outs) != len(word) {
		return nil, fmt.Errorf("mealy: SUL returned %d outputs for %d inputs", len(outs), len(word))
	}
	return outs, nil
}

// insert records outs along word; a cached prefix whose output differs is
// nondeterminism.
func (o *Oracle) insert(word []int, outs []string) error {
	n := o.root
	for i, a := range word {
		k, ok := n.kids[a]
		if !ok {
			if n.kids == nil {
				n.kids = make(map[int]*cacheNode)
			}
			k = &cacheNode{out: outs[i]}
			n.kids[a] = k
		} else if k.out != outs[i] {
			cached, _ := o.Cached(word[:i+1])
			return o.characterize(word[:i+1], cached, outs[:i+1])
		}
		n = k
	}
	return nil
}

// nondetRepeats is how many extra executions characterize spends on a word
// that answered two ways, so the report shows how often each answer occurs.
const nondetRepeats = 4

func (o *Oracle) characterize(word []int, first, second []string) *NondeterminismError {
	e := &NondeterminismError{Word: slices.Clone(word)}
	add := func(outs []string) {
		for i := range e.Observed {
			if slices.Equal(e.Observed[i].Outputs, outs) {
				e.Observed[i].Count++
				return
			}
		}
		e.Observed = append(e.Observed, Observation{Outputs: slices.Clone(outs), Count: 1})
	}
	add(first)
	add(second)
	for range nondetRepeats {
		if outs, err := o.run(word); err == nil {
			add(outs)
		}
	}
	return e
}
