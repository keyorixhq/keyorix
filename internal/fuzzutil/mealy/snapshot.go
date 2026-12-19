package mealy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
)

// SnapshotFormat is the layout version of a Snapshot. ToolVersion names the
// learner that produced it; bump it when a learner change can change the
// machine learned from the same system, so a diff caused by the tool is told
// apart from one caused by the system.
const (
	SnapshotFormat = 1
	ToolVersion    = "mealy-lstar/1"
)

// Snapshot is a canonical, deterministic record of a learned machine, meant
// to be committed and compared with the next learn of the same system. The
// machine is minimised and only reachable states are kept; a state is named by
// its output signature (a hash of its outputs, one per input), so two
// isomorphic machines give the same bytes whatever numbering the learner used.
// Hash covers the alphabet, the probes and the machine, not Tool or Commit, so
// relearning an unchanged system on a new commit keeps the hash.
type Snapshot struct {
	Format   int             `json:"format"`
	Tool     string          `json:"tool"`
	Commit   string          `json:"commit"`
	Hash     string          `json:"hash"`
	Alphabet []string        `json:"alphabet"`
	Probes   []string        `json:"probes"` // what is observed after each input
	Init     string          `json:"init"`
	States   []SnapshotState `json:"states"` // sorted by name
}

// SnapshotState is one state: a shortest access word and one transition per
// input, in alphabet order.
type SnapshotState struct {
	Name        string               `json:"name"`
	Access      string               `json:"access"`
	Transitions []SnapshotTransition `json:"transitions"`
}

// SnapshotTransition is the output of one input and the state it leads to.
type SnapshotTransition struct {
	Symbol string `json:"symbol"`
	Output string `json:"output"`
	To     string `json:"to"`
}

// NewSnapshot builds the canonical snapshot of m.
func NewSnapshot(m *Machine, probes []string, commit string) (*Snapshot, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	mm, acc := minimise(m)
	names := signatureNames(mm)
	s := &Snapshot{Format: SnapshotFormat, Tool: ToolVersion, Commit: commit,
		Alphabet: slices.Clone(m.Inputs), Probes: slices.Clone(probes), Init: names[mm.Init]}
	for q := range mm.NumStates() {
		st := SnapshotState{Name: names[q], Access: Words(m.Inputs, acc[q])}
		for a, in := range m.Inputs {
			st.Transitions = append(st.Transitions, SnapshotTransition{Symbol: in, Output: mm.Out[q][a], To: names[mm.Next[q][a]]})
		}
		s.States = append(s.States, st)
	}
	sort.Slice(s.States, func(i, j int) bool { return s.States[i].Name < s.States[j].Name })
	s.Hash = s.contentHash()
	return s, nil
}

// minimise merges equivalent states and drops unreachable ones. States are
// numbered in breadth-first discovery order from Init (inputs in alphabet
// order), which depends only on the machine's structure; acc holds the access
// word of each.
func minimise(m *Machine) (*Machine, [][]int) {
	class := bisimulationClasses(m, m)[:m.NumStates()]
	reach := accessWords(m)
	ids := map[int]int{}
	var reps []int
	var acc [][]int
	order := []int{m.Init}
	seen := map[int]bool{m.Init: true}
	for len(order) > 0 {
		s := order[0]
		order = order[1:]
		if _, ok := ids[class[s]]; !ok {
			ids[class[s]] = len(reps)
			reps = append(reps, s)
			acc = append(acc, reach[s])
		}
		for a := range m.Inputs {
			if t := m.Next[s][a]; !seen[t] {
				seen[t] = true
				order = append(order, t)
			}
		}
	}
	out := &Machine{Inputs: m.Inputs, Init: 0}
	for _, s := range reps {
		next := make([]int, len(m.Inputs))
		for a := range m.Inputs {
			next[a] = ids[class[m.Next[s][a]]]
		}
		out.Next = append(out.Next, next)
		out.Out = append(out.Out, slices.Clone(m.Out[s]))
	}
	return out, acc
}

// signatureNames names each state of a minimal machine "s" + 8 hex digits of
// the hash of its output row. States with the same row (they differ only
// later) get a suffix from the shortest refinement depth that tells that
// group apart, so a change elsewhere renames as few states as possible.
func signatureNames(m *Machine) []string {
	n := m.NumStates()
	sig := make([]string, n)
	for s := range n {
		sig[s] = shortHash(strings.Join(m.Out[s], "\x1f"))
	}
	names := slices.Clone(sig)
	groups := map[string][]int{}
	for s, g := range sig {
		groups[g] = append(groups[g], s)
	}
	level := sig
	for depth := 1; depth <= n; depth++ {
		pending := false
		for _, g := range groups {
			if len(g) > 1 && names[g[0]] == sig[g[0]] {
				pending = true
			}
		}
		if !pending {
			break
		}
		nextLevel := make([]string, n)
		for s := range n {
			parts := []string{level[s]}
			for a := range m.Inputs {
				parts = append(parts, level[m.Next[s][a]])
			}
			nextLevel[s] = shortHash(strings.Join(parts, ","))
		}
		level = nextLevel
		for _, g := range groups {
			if len(g) < 2 || names[g[0]] != sig[g[0]] {
				continue
			}
			distinct := map[string]bool{}
			for _, s := range g {
				distinct[level[s]] = true
			}
			if len(distinct) == len(g) {
				for _, s := range g {
					names[s] = fmt.Sprintf("%s.%d.%s", sig[s], depth, level[s][1:])
				}
			}
		}
	}
	return names
}

func shortHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return "s" + hex.EncodeToString(h[:4])
}

func (s *Snapshot) contentHash() string {
	b, _ := json.Marshal(struct {
		Alphabet []string        `json:"alphabet"`
		Probes   []string        `json:"probes"`
		Init     string          `json:"init"`
		States   []SnapshotState `json:"states"`
	}{s.Alphabet, s.Probes, s.Init, s.States})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Marshal returns the snapshot as JSON with one line per header field, state
// and transition, so a changed transition is a one-line change in a review.
func (s *Snapshot) Marshal() ([]byte, error) {
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return string(b)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "{\n \"format\": %d,\n \"tool\": %s,\n \"commit\": %s,\n \"hash\": %s,\n \"alphabet\": %s,\n \"probes\": [\n",
		s.Format, enc(s.Tool), enc(s.Commit), enc(s.Hash), enc(s.Alphabet))
	for i, p := range s.Probes {
		fmt.Fprintf(&b, "  %s%s\n", enc(p), comma(i, len(s.Probes)))
	}
	fmt.Fprintf(&b, " ],\n \"init\": %s,\n \"states\": [\n", enc(s.Init))
	for i, st := range s.States {
		fmt.Fprintf(&b, "  {\"name\": %s, \"access\": %s, \"transitions\": [\n", enc(st.Name), enc(st.Access))
		for j, tr := range st.Transitions {
			fmt.Fprintf(&b, "   %s%s\n", enc(tr), comma(j, len(st.Transitions)))
		}
		fmt.Fprintf(&b, "  ]}%s\n", comma(i, len(s.States)))
	}
	b.WriteString(" ]\n}\n")
	if !json.Valid([]byte(b.String())) {
		return nil, fmt.Errorf("mealy: snapshot encoding is not valid JSON")
	}
	return []byte(b.String()), nil
}

func comma(i, n int) string {
	if i < n-1 {
		return ","
	}
	return ""
}

// ParseSnapshot reads a snapshot and checks its format and hash, so a
// hand-edited baseline is refused rather than silently compared.
func ParseSnapshot(b []byte) (*Snapshot, error) {
	var s Snapshot
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("mealy: snapshot: %w", err)
	}
	if s.Format != SnapshotFormat {
		return nil, fmt.Errorf("mealy: snapshot format %d, this tool reads %d", s.Format, SnapshotFormat)
	}
	if got := s.contentHash(); got != s.Hash {
		return nil, fmt.Errorf("mealy: snapshot hash %s does not match its content (%s): edited by hand?", s.Hash, got)
	}
	if _, err := s.Machine(); err != nil {
		return nil, err
	}
	return &s, nil
}

// Machine rebuilds the machine a snapshot records, states in snapshot order.
func (s *Snapshot) Machine() (*Machine, error) {
	idx := map[string]int{}
	for i, st := range s.States {
		idx[st.Name] = i
	}
	init, ok := idx[s.Init]
	if !ok {
		return nil, fmt.Errorf("mealy: snapshot initial state %q not listed", s.Init)
	}
	m := &Machine{Inputs: s.Alphabet, Init: init}
	for _, st := range s.States {
		if len(st.Transitions) != len(s.Alphabet) {
			return nil, fmt.Errorf("mealy: snapshot state %s has %d transitions for %d inputs", st.Name, len(st.Transitions), len(s.Alphabet))
		}
		next := make([]int, len(s.Alphabet))
		out := make([]string, len(s.Alphabet))
		for a, tr := range st.Transitions {
			to, ok := idx[tr.To]
			if tr.Symbol != s.Alphabet[a] || !ok {
				return nil, fmt.Errorf("mealy: snapshot state %s transition %d (%s -> %s) is malformed", st.Name, a, tr.Symbol, tr.To)
			}
			next[a], out[a] = to, tr.Output
		}
		m.Names = append(m.Names, st.Name)
		m.Next = append(m.Next, next)
		m.Out = append(m.Out, out)
	}
	return m, m.Validate()
}

// ChangeClass classifies one change between two snapshots.
type ChangeClass string

// Change classes, each with the one-line explanation the diff prints.
const (
	ChangeNowAccepted ChangeClass = "now-accepted"
	ChangeNowRefused  ChangeClass = "now-refused"
	ChangeOutput      ChangeClass = "changed-output"
	ChangeAdded       ChangeClass = "added"
	ChangeRemoved     ChangeClass = "removed"
	ChangeRetargeted  ChangeClass = "retargeted"
)

// ChangeExplanation is the one-line meaning of each class.
var ChangeExplanation = map[ChangeClass]string{
	ChangeNowAccepted: "accepted now where the baseline refused it after the same sequence: something is authorised that was not",
	ChangeNowRefused:  "refused now where the baseline accepted it after the same sequence: something that worked no longer does",
	ChangeOutput:      "accepted (or refused) as before, but the answer or the session observed after it differs",
	ChangeAdded:       "transition of a state the baseline does not have (a new combination of answers is reachable)",
	ChangeRemoved:     "transition of a baseline state no sequence reaches any more",
	ChangeRetargeted:  "same state and answer, but the input now leads to a different state",
}

// Change is one difference between a baseline and a new snapshot. For the
// behavioural classes (now-accepted, now-refused, changed-output) Word is a
// shortest replay on which the outputs first differ, on its last input, and
// Count folds the reachable state pairs that show the same change. For the
// structural classes Word is the access word of the state (in the snapshot
// that has it) plus the input.
type Change struct {
	Class         ChangeClass
	Symbol        string
	Word          string
	Before, After string // outputs (structural: "output -> state")
	State         string
	Count         int
}

// DiffSnapshots compares a baseline with a new snapshot of the same alphabet
// and probes. classify decides accepted versus refused as for Diff (old plays
// the intended machine); nil reports every output change as changed-output.
// The result is ordered by symbol (alphabet order), then class, then word.
func DiffSnapshots(old, cur *Snapshot, classify Classifier) ([]Change, error) {
	if !slices.Equal(old.Alphabet, cur.Alphabet) {
		return nil, fmt.Errorf("mealy: alphabets differ (%v vs %v): not comparable, review and replace the baseline", old.Alphabet, cur.Alphabet)
	}
	if !slices.Equal(old.Probes, cur.Probes) {
		return nil, fmt.Errorf("mealy: probes differ: every output may change, review and replace the baseline")
	}
	om, err := old.Machine()
	if err != nil {
		return nil, err
	}
	cm, err := cur.Machine()
	if err != nil {
		return nil, err
	}
	var out []Change
	for _, d := range transitionDiffs(cm, om, classify) {
		class := ChangeOutput
		switch d.Kind {
		case ExtraTransition:
			class = ChangeNowAccepted
		case MissingTransition:
			class = ChangeNowRefused
		}
		out = append(out, Change{Class: class, Symbol: cur.Alphabet[d.Word[len(d.Word)-1]], Word: Words(cur.Alphabet, d.Word),
			Before: d.Intended, After: d.Learned, State: d.LearnedState, Count: d.Count})
	}
	type key struct{ state, sym string }
	index := func(s *Snapshot) map[key]SnapshotTransition {
		m := map[key]SnapshotTransition{}
		for _, st := range s.States {
			for _, tr := range st.Transitions {
				m[key{st.Name, tr.Symbol}] = tr
			}
		}
		return m
	}
	access := func(s *Snapshot) map[string]string {
		m := map[string]string{}
		for _, st := range s.States {
			m[st.Name] = st.Access
		}
		return m
	}
	oi, ci, oa, ca := index(old), index(cur), access(old), access(cur)
	structural := func(class ChangeClass, k key, acc string, before, after string) {
		w := k.sym
		if acc != "<empty>" {
			w = acc + " " + k.sym
		}
		out = append(out, Change{Class: class, Symbol: k.sym, Word: w, Before: before, After: after, State: k.state, Count: 1})
	}
	for k, tr := range ci {
		otr, ok := oi[k]
		switch {
		case !ok:
			structural(ChangeAdded, k, ca[k.state], "", tr.Output+" -> "+tr.To)
		case otr.To != tr.To:
			structural(ChangeRetargeted, k, ca[k.state], otr.Output+" -> "+otr.To, tr.Output+" -> "+tr.To)
		}
	}
	for k, tr := range oi {
		if _, ok := ci[k]; !ok {
			structural(ChangeRemoved, k, oa[k.state], tr.Output+" -> "+tr.To, "")
		}
	}
	pos := map[string]int{}
	for i, in := range cur.Alphabet {
		pos[in] = i
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Symbol != b.Symbol {
			return pos[a.Symbol] < pos[b.Symbol]
		}
		if a.Class != b.Class {
			return a.Class < b.Class
		}
		if len(a.Word) != len(b.Word) {
			return len(a.Word) < len(b.Word)
		}
		return a.Word+a.State < b.Word+b.State
	})
	return out, nil
}

// WriteSnapshotDiff prints the changes grouped by symbol, with a legend of
// the classes that occur. The bytes depend only on the two snapshots.
func WriteSnapshotDiff(w io.Writer, old, cur *Snapshot, changes []Change) error {
	var b strings.Builder
	fmt.Fprintf(&b, "baseline: %d states, hash %.12s, commit %s, tool %s\n", len(old.States), old.Hash, old.Commit, old.Tool)
	fmt.Fprintf(&b, "learned:  %d states, hash %.12s, commit %s, tool %s\n", len(cur.States), cur.Hash, cur.Commit, cur.Tool)
	if len(changes) == 0 {
		b.WriteString("no changes\n")
		_, err := io.WriteString(w, b.String())
		return err
	}
	counts := map[ChangeClass]int{}
	for _, c := range changes {
		counts[c.Class]++
	}
	fmt.Fprintf(&b, "changes: %d\n", len(changes))
	for _, cl := range []ChangeClass{ChangeNowAccepted, ChangeNowRefused, ChangeOutput, ChangeAdded, ChangeRemoved, ChangeRetargeted} {
		if counts[cl] > 0 {
			fmt.Fprintf(&b, "  %-15s %4d  %s\n", cl, counts[cl], ChangeExplanation[cl])
		}
	}
	sym := ""
	for _, c := range changes {
		if c.Symbol != sym {
			sym = c.Symbol
			fmt.Fprintf(&b, "\n## %s\n", sym)
		}
		fmt.Fprintf(&b, "  %-15s replay: %s\n", c.Class, c.Word)
		fmt.Fprintf(&b, "  %-15s   before: %s  after: %s  (state %s", "", orDash(c.Before), orDash(c.After), c.State)
		if c.Count > 1 {
			fmt.Fprintf(&b, ", %d state pairs", c.Count)
		}
		b.WriteString(")\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
