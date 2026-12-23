package mealy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
)

// Temporal properties checked on a learned machine by graph search. A
// property holds for the learned abstraction only: the alphabet, the probes
// and the states the learner found (docs/fuzzing/auth-fsm-properties.md).
// Every check is exhaustive over that graph and returns a shortest
// counterexample as a replay word, in the format Words prints.

// Property kinds.
const (
	KindSafety     = "safety-reachability" // from From, no transition matching Forbid unless one matching Unless came first
	KindEquivalent = "equivalent-effect"   // every state of A and every state of B answer every word alike
	KindReset      = "reset"               // from every state of From, at most Bound inputs reach Target
	KindMonotone   = "monotone"            // no input outside Allow raises the level of the state
)

// PropertyFile is the reviewed list of properties for one SUL. Label is a
// regular expression with one group that extracts the state label (what the
// probe observed after the input) from a transition output.
type PropertyFile struct {
	Format     int        `json:"format"`
	Label      string     `json:"label"`
	Properties []Property `json:"properties"`
}

// Property is one property. Selectors and matchers are described at
// selectStates and CheckProperty. KnownOpen names the tracking issue of a
// property that is violated and not yet fixed; a test treats it as expected
// to fail and fails once it holds, so the mark cannot outlive the defect.
type Property struct {
	ID        string   `json:"id"`
	Kind      string   `json:"kind"`
	Machine   string   `json:"machine,omitempty"` // which machine it is about (the test maps names to machines)
	Says      string   `json:"says"`
	Cite      string   `json:"cite"`
	KnownOpen string   `json:"known_open,omitempty"`
	From      []string `json:"from,omitempty"`
	Forbid    string   `json:"forbid,omitempty"`
	Unless    []string `json:"unless,omitempty"`
	A         []string `json:"a,omitempty"`
	B         []string `json:"b,omitempty"`
	Except    []string `json:"except,omitempty"` // equivalent-effect: inputs left out of the compared words
	Target    []string `json:"target,omitempty"`
	Bound     int      `json:"bound,omitempty"`
	Levels    []Level  `json:"levels,omitempty"`
	Allow     []string `json:"allow,omitempty"`
}

// Level is one privilege level of a monotone property; levels are listed
// lowest first and a state takes the first level whose Label matches.
type Level struct {
	Name  string `json:"name"`
	Label string `json:"label"`
}

// PropertyResult is the result of one property. When it does not hold, Replay is a
// shortest word from the initial state that shows it (Other is the second
// word of an equivalent-effect pair) and Outputs are the outputs along it.
type PropertyResult struct {
	Holds         bool
	Replay, Other []int
	Outputs       []string
	OtherOutputs  []string
	Detail        string
}

// maxPropertyFile bounds a property file; the reviewed list is a few kilobytes.
const maxPropertyFile = 1 << 20

// ParsePropertyFile reads a property file and checks that every property has
// an id, a known kind, a statement and a citation.
func ParsePropertyFile(b []byte) (*PropertyFile, error) {
	var f PropertyFile
	if len(b) > maxPropertyFile {
		return nil, fmt.Errorf("mealy: property file is %d bytes, the limit is %d", len(b), maxPropertyFile)
	}
	dec := json.NewDecoder(io.LimitReader(bytes.NewReader(b), maxPropertyFile))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("mealy: property file: %w", err)
	}
	if f.Format != 1 {
		return nil, fmt.Errorf("mealy: property file format %d, this tool reads 1", f.Format)
	}
	seen := map[string]bool{}
	for _, p := range f.Properties {
		switch {
		case p.ID == "" || seen[p.ID]:
			return nil, fmt.Errorf("mealy: property id %q missing or repeated", p.ID)
		case p.Says == "" || p.Cite == "":
			return nil, fmt.Errorf("mealy: property %s needs a statement and a citation", p.ID)
		}
		seen[p.ID] = true
	}
	return &f, nil
}

// checker holds the per-machine data every property kind needs.
type checker struct {
	m      *Machine
	acc    [][]int  // shortest access word per state, nil when unreachable
	labels []string // state label, from the outputs of the transitions into it
}

func newChecker(m *Machine, label string) (*checker, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	re, err := regexp.Compile(label)
	if err != nil || re.NumSubexp() != 1 {
		return nil, fmt.Errorf("mealy: label pattern %q must compile and have one group", label)
	}
	c := &checker{m: m, acc: accessWords(m), labels: make([]string, m.NumStates())}
	set := make([]bool, m.NumStates())
	for s := range m.NumStates() {
		if c.acc[s] == nil {
			continue
		}
		for a := range m.Inputs {
			t, sub := m.Next[s][a], re.FindStringSubmatch(m.Out[s][a])
			if sub == nil {
				return nil, fmt.Errorf("mealy: output %q has no label", m.Out[s][a])
			}
			if set[t] && c.labels[t] != sub[1] {
				return nil, fmt.Errorf("mealy: state %s is entered with labels %q and %q: the label is not a function of the state", m.StateName(t), c.labels[t], sub[1])
			}
			c.labels[t], set[t] = sub[1], true
		}
	}
	return c, nil
}

// selectStates returns the reachable states matching every term:
//
//	all                 every reachable state
//	init                the initial state
//	word <symbols>      the state the word leads to from the initial state
//	after <re>          states entered by a transition whose "symbol output" matches
//	label <re>          states whose label matches
//	on <symbol> <re>    states whose output on symbol matches
//
// An empty result is an error: a property about no state holds vacuously.
func (c *checker) selectStates(terms []string) ([]bool, error) {
	n := c.m.NumStates()
	sel := make([]bool, n)
	for s := range n {
		sel[s] = c.acc[s] != nil
	}
	if len(terms) == 0 {
		return nil, fmt.Errorf("mealy: empty selector")
	}
	for _, term := range terms {
		op, arg, _ := strings.Cut(term, " ")
		keep := make([]bool, n)
		switch op {
		case "all":
			copy(keep, sel)
		case "init":
			keep[c.m.Init] = true
		case "word":
			w, err := ParseWord(c.m.Inputs, arg)
			if err != nil {
				return nil, err
			}
			_, s := c.m.Run(w)
			keep[s] = true
		case "after", "label", "on":
			sym := -1
			if op == "on" {
				var name string
				name, arg, _ = strings.Cut(arg, " ")
				if sym = slices.Index(c.m.Inputs, name); sym < 0 {
					return nil, fmt.Errorf("mealy: selector %q: unknown symbol %q", term, name)
				}
			}
			re, err := regexp.Compile(arg)
			if err != nil {
				return nil, fmt.Errorf("mealy: selector %q: %w", term, err)
			}
			for s := range n {
				switch {
				case c.acc[s] == nil:
				case op == "label":
					keep[s] = re.MatchString(c.labels[s])
				case op == "on":
					keep[s] = re.MatchString(c.m.Out[s][sym])
				default:
					for a := range c.m.Inputs {
						if re.MatchString(c.m.Inputs[a] + " " + c.m.Out[s][a]) {
							keep[c.m.Next[s][a]] = true
						}
					}
				}
			}
		default:
			return nil, fmt.Errorf("mealy: selector %q: unknown term %q", term, op)
		}
		for s := range n {
			sel[s] = sel[s] && keep[s]
		}
	}
	if !slices.Contains(sel, true) {
		return nil, fmt.Errorf("mealy: selector %q matches no reachable state: the property would hold vacuously", terms)
	}
	return sel, nil
}

func compileAll(res []string) ([]*regexp.Regexp, error) {
	var out []*regexp.Regexp
	for _, r := range res {
		re, err := regexp.Compile(r)
		if err != nil {
			return nil, err
		}
		out = append(out, re)
	}
	return out, nil
}

func symbolIndexes(inputs, names []string) ([]bool, error) {
	set := make([]bool, len(inputs))
	for _, n := range names {
		i := slices.Index(inputs, n)
		if i < 0 {
			return nil, fmt.Errorf("mealy: unknown symbol %q", n)
		}
		set[i] = true
	}
	return set, nil
}

// CheckProperty decides p on m; label is the property file's Label. An error
// means the property cannot be decided as written (a malformed field, an
// unknown symbol, a vacuous selector), never that it is violated.
func CheckProperty(m *Machine, label string, p Property) (PropertyResult, error) {
	c, err := newChecker(m, label)
	if err != nil {
		return PropertyResult{}, err
	}
	var v PropertyResult
	switch p.Kind {
	case KindSafety:
		v, err = c.safety(p)
	case KindEquivalent:
		v, err = c.equivalent(p)
	case KindReset:
		v, err = c.reset(p)
	case KindMonotone:
		v, err = c.monotone(p)
	default:
		err = fmt.Errorf("unknown kind %q", p.Kind)
	}
	if err != nil {
		return PropertyResult{}, fmt.Errorf("mealy: property %s: %w", p.ID, err)
	}
	if !v.Holds {
		v.Outputs, _ = m.Run(v.Replay)
		if v.Other != nil {
			v.OtherOutputs, _ = m.Run(v.Other)
		}
	}
	return v, nil
}

// safety searches the product of the machine with a two-phase monitor:
// armed on entering a From state, disarmed by a transition matching Unless
// (checked first, so the releasing input itself is allowed). A Forbid
// transition taken while armed is a violation; breadth-first from the initial
// state, so the first one found is a shortest replay.
func (c *checker) safety(p Property) (PropertyResult, error) {
	from, err := c.selectStates(p.From)
	if err != nil {
		return PropertyResult{}, err
	}
	if p.Forbid == "" {
		return PropertyResult{}, fmt.Errorf("safety needs forbid")
	}
	forbid, err := regexp.Compile(p.Forbid)
	if err != nil {
		return PropertyResult{}, err
	}
	unless, err := compileAll(p.Unless)
	if err != nil {
		return PropertyResult{}, err
	}
	type node struct {
		s     int
		armed bool
	}
	start := node{c.m.Init, from[c.m.Init]}
	words := map[node][]int{start: {}}
	queue := []node{start}
	for len(queue) > 0 {
		x := queue[0]
		queue = queue[1:]
		for a := range c.m.Inputs {
			tr := c.m.Inputs[a] + " " + c.m.Out[x.s][a]
			t := c.m.Next[x.s][a]
			next := node{t, x.armed || from[t]}
			if slices.ContainsFunc(unless, func(re *regexp.Regexp) bool { return re.MatchString(tr) }) {
				next.armed = false
			} else if x.armed && forbid.MatchString(tr) {
				return PropertyResult{Replay: concat(words[x], []int{a}), Detail: "forbidden: " + tr}, nil
			}
			if _, ok := words[next]; !ok {
				words[next] = concat(words[x], []int{a})
				queue = append(queue, next)
			}
		}
	}
	return PropertyResult{Holds: true}, nil
}

// equivalent compares every state of A with every state of B on all words
// over the alphabet minus Except, and reports the pair whose two replays are
// shortest in total.
func (c *checker) equivalent(p Property) (PropertyResult, error) {
	as, err := c.selectStates(p.A)
	if err != nil {
		return PropertyResult{}, err
	}
	bs, err := c.selectStates(p.B)
	if err != nil {
		return PropertyResult{}, err
	}
	skip, err := symbolIndexes(c.m.Inputs, p.Except)
	if err != nil {
		return PropertyResult{}, err
	}
	best := PropertyResult{Holds: true}
	for sa := range as {
		for sb := range bs {
			if !as[sa] || !bs[sb] {
				continue
			}
			w := c.distinguish(sa, sb, skip)
			if w == nil {
				continue
			}
			r, o := concat(c.acc[sa], w), concat(c.acc[sb], w)
			if best.Holds || len(r)+len(o) < len(best.Replay)+len(best.Other) {
				best = PropertyResult{Replay: r, Other: o, Detail: fmt.Sprintf("states %s and %s differ after %s", c.m.StateName(sa), c.m.StateName(sb), Words(c.m.Inputs, w))}
			}
		}
	}
	return best, nil
}

// distinguish is a shortest word over the inputs not in skip on which sa and
// sb give different outputs, or nil.
func (c *checker) distinguish(sa, sb int, skip []bool) []int {
	type pair struct{ a, b int }
	start := pair{sa, sb}
	words := map[pair][]int{start: {}}
	queue := []pair{start}
	for len(queue) > 0 {
		x := queue[0]
		queue = queue[1:]
		for a := range c.m.Inputs {
			if skip[a] {
				continue
			}
			if c.m.Out[x.a][a] != c.m.Out[x.b][a] {
				return concat(words[x], []int{a})
			}
			q := pair{c.m.Next[x.a][a], c.m.Next[x.b][a]}
			if _, ok := words[q]; !ok {
				words[q] = concat(words[x], []int{a})
				queue = append(queue, q)
			}
		}
	}
	return nil
}

// reset computes, backwards from Target, the fewest inputs from each state to
// a Target state; a From state further than Bound (or with no way back) is a
// violation, reported with its shortest access word.
func (c *checker) reset(p Property) (PropertyResult, error) {
	from, err := c.selectStates(p.From)
	if err != nil {
		return PropertyResult{}, err
	}
	target, err := c.selectStates(p.Target)
	if err != nil {
		return PropertyResult{}, err
	}
	if p.Bound < 1 {
		return PropertyResult{}, fmt.Errorf("reset needs bound >= 1")
	}
	n := c.m.NumStates()
	dist := make([]int, n)
	var queue []int
	for s := range n {
		dist[s] = -1
		if target[s] {
			dist[s] = 0
			queue = append(queue, s)
		}
	}
	for len(queue) > 0 {
		t := queue[0]
		queue = queue[1:]
		for s := range n {
			if dist[s] >= 0 {
				continue
			}
			if slices.Contains(c.m.Next[s], t) {
				dist[s] = dist[t] + 1
				queue = append(queue, s)
			}
		}
	}
	v := PropertyResult{Holds: true}
	for s := range n {
		if !from[s] || (dist[s] >= 0 && dist[s] <= p.Bound) {
			continue
		}
		if v.Holds || len(c.acc[s]) < len(v.Replay) {
			d := "no input sequence returns to the target"
			if dist[s] > 0 {
				d = fmt.Sprintf("the shortest way back takes %d inputs", dist[s])
			}
			v = PropertyResult{Replay: c.acc[s], Detail: fmt.Sprintf("state %s (label %q): %s, bound %d", c.m.StateName(s), c.labels[s], d, p.Bound)}
		}
	}
	return v, nil
}

// monotone checks every reachable transition on an input outside Allow: the
// level of the state it enters is not above the level of the state it leaves.
// A reachable state no level matches is an error, not a pass.
func (c *checker) monotone(p Property) (PropertyResult, error) {
	if len(p.Levels) == 0 {
		return PropertyResult{}, fmt.Errorf("monotone needs levels")
	}
	allow, err := symbolIndexes(c.m.Inputs, p.Allow)
	if err != nil {
		return PropertyResult{}, err
	}
	var res []*regexp.Regexp
	for _, l := range p.Levels {
		re, err := regexp.Compile(l.Label)
		if err != nil {
			return PropertyResult{}, err
		}
		res = append(res, re)
	}
	level := make([]int, c.m.NumStates())
	for s := range c.m.NumStates() {
		if c.acc[s] == nil {
			continue
		}
		level[s] = slices.IndexFunc(res, func(re *regexp.Regexp) bool { return re.MatchString(c.labels[s]) })
		if level[s] < 0 {
			return PropertyResult{}, fmt.Errorf("label %q of state %s matches no level", c.labels[s], c.m.StateName(s))
		}
	}
	v := PropertyResult{Holds: true}
	for s := range c.m.NumStates() {
		if c.acc[s] == nil {
			continue
		}
		for a := range c.m.Inputs {
			t := c.m.Next[s][a]
			if allow[a] || level[t] <= level[s] {
				continue
			}
			if v.Holds || len(c.acc[s])+1 < len(v.Replay) {
				v = PropertyResult{Replay: concat(c.acc[s], []int{a}), Detail: fmt.Sprintf("%s raises %s to %s", c.m.Inputs[a], p.Levels[level[s]].Name, p.Levels[level[t]].Name)}
			}
		}
	}
	return v, nil
}

// ConfirmTransitions executes every transition of m once more on sul, times
// times each: the access word of every reachable state followed by every
// input, each from a reset. It returns the first word whose answer differs
// from m or from an earlier execution, with both answers, or nil. Run after a
// learn (or on a committed baseline) it is the determinism check the learner's
// cache only samples: every transition the properties rely on is observed
// again, so a property verdict cannot rest on a one-off answer.
func ConfirmTransitions(m *Machine, sul SUL, times int) (word []int, want, got []string, err error) {
	acc := accessWords(m)
	for s := range m.NumStates() {
		if acc[s] == nil {
			continue
		}
		for a := range m.Inputs {
			w := concat(acc[s], []int{a})
			want, _ = m.Run(w)
			for range times {
				got, err = sul.Query(w)
				if err != nil {
					return w, want, nil, err
				}
				if !slices.Equal(want, got) {
					return w, want, got, nil
				}
			}
		}
	}
	return nil, nil, nil, nil
}
