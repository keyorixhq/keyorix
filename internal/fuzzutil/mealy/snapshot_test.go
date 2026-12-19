package mealy

import (
	"strings"
	"testing"
)

// toySession is a hand-made two-state session machine: anon and user.
func toySession() *Machine {
	return &Machine{
		Inputs: []string{"login", "read", "logout"},
		Next:   [][]int{{1, 0, 0}, {1, 1, 0}},
		Out: [][]string{
			{"2xx/user", "4xx/anon", "4xx/anon"},
			{"2xx/user", "2xx/user", "2xx/anon"},
		},
	}
}

// toySessionRenumbered is toySession with the states swapped, a duplicate of
// the user state and an unreachable state: the same machine to a snapshot.
func toySessionRenumbered() *Machine {
	return &Machine{
		Inputs: []string{"login", "read", "logout"},
		Init:   1,
		Next:   [][]int{{2, 0, 1}, {0, 1, 1}, {2, 0, 1}, {3, 3, 3}},
		Out: [][]string{
			{"2xx/user", "2xx/user", "2xx/anon"},
			{"2xx/user", "4xx/anon", "4xx/anon"},
			{"2xx/user", "2xx/user", "2xx/anon"},
			{"x", "x", "x"},
		},
	}
}

func okClassify(old, cur string) Kind {
	ok := func(s string) bool { return strings.HasPrefix(s, "2") }
	switch {
	case !ok(old) && ok(cur):
		return ExtraTransition
	case ok(old) && !ok(cur):
		return MissingTransition
	}
	return DifferentOutput
}

func mustSnapshot(t *testing.T, m *Machine, commit string) *Snapshot {
	t.Helper()
	s, err := NewSnapshot(m, []string{"profile"}, commit)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSnapshotIsCanonical(t *testing.T) {
	a := mustSnapshot(t, toySession(), "c1")
	b := mustSnapshot(t, toySessionRenumbered(), "c2")
	if a.Hash != b.Hash {
		t.Fatalf("isomorphic machines hash differently: %s vs %s", a.Hash, b.Hash)
	}
	if len(b.States) != 2 {
		t.Fatalf("duplicate and unreachable states kept: %d states", len(b.States))
	}
	ab, _ := a.Marshal()
	b.Commit = "c1"
	bb, _ := b.Marshal()
	if string(ab) != string(bb) {
		t.Fatalf("same machine, different bytes:\n%s\n%s", ab, bb)
	}
	if a.States[0].Access == "" || !strings.HasPrefix(a.Init, "s") {
		t.Fatalf("state names or access words missing: %+v", a)
	}
}

func TestSnapshotRoundTripAndHashCheck(t *testing.T) {
	a := mustSnapshot(t, toySession(), "c1")
	raw, err := a.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseSnapshot(raw)
	if err != nil {
		t.Fatal(err)
	}
	changes, err := DiffSnapshots(a, back, okClassify)
	if err != nil || len(changes) != 0 {
		t.Fatalf("round trip changed the machine: %v %v", changes, err)
	}
	if again, _ := back.Marshal(); string(again) != string(raw) {
		t.Fatalf("re-encoding changed the bytes:\n%s\n%s", raw, again)
	}
	edited := strings.Replace(string(raw), `"4xx/anon"`, `"2xx/anon"`, 1)
	if _, err := ParseSnapshot([]byte(edited)); err == nil || !strings.Contains(err.Error(), "does not match its content") {
		t.Fatalf("hand-edited snapshot accepted: %v", err)
	}
}

func TestSnapshotNamesStatesWithEqualOutputs(t *testing.T) {
	// q0 and q1 answer "x" alike; only their successors tell them apart.
	m := &Machine{Inputs: []string{"a"}, Next: [][]int{{1}, {2}, {2}}, Out: [][]string{{"x"}, {"x"}, {"y"}}}
	s := mustSnapshot(t, m, "")
	seen := map[string]bool{}
	for _, st := range s.States {
		if seen[st.Name] {
			t.Fatalf("duplicate state name %s", st.Name)
		}
		seen[st.Name] = true
	}
	if len(seen) != 3 {
		t.Fatalf("want 3 states, got %v", seen)
	}
}

func TestDiffSnapshotsReportsBehaviourAndStructure(t *testing.T) {
	base := mustSnapshot(t, toySession(), "c1")
	// The anon state now answers read with 2xx: a refused input is accepted.
	m := toySession()
	m.Out[0][1] = "2xx/anon"
	// And the user state now refuses logout.
	m.Out[1][2] = "4xx/user"
	m.Next[1][2] = 1
	cur := mustSnapshot(t, m, "c2")

	changes, err := DiffSnapshots(base, cur, okClassify)
	if err != nil {
		t.Fatal(err)
	}
	var accepted, refused, added, removed int
	for _, c := range changes {
		switch c.Class {
		case ChangeNowAccepted:
			accepted++
			if c.Word != "read" || c.Before != "4xx/anon" || c.After != "2xx/anon" {
				t.Errorf("now-accepted change: %+v", c)
			}
		case ChangeNowRefused:
			refused++
			if c.Word != "login logout" || c.Symbol != "logout" {
				t.Errorf("now-refused change: %+v", c)
			}
		case ChangeAdded:
			added++
		case ChangeRemoved:
			removed++
		}
	}
	// Both states changed their output row, so both are renamed: every
	// transition of the baseline is removed and every new one added.
	if accepted != 1 || refused != 1 || added != 6 || removed != 6 {
		t.Fatalf("accepted %d refused %d added %d removed %d:\n%+v", accepted, refused, added, removed, changes)
	}
	for i := 1; i < len(changes); i++ {
		if pos(base.Alphabet, changes[i].Symbol) < pos(base.Alphabet, changes[i-1].Symbol) {
			t.Fatalf("changes not grouped by symbol: %+v", changes)
		}
	}

	var b strings.Builder
	if err := WriteSnapshotDiff(&b, base, cur, changes); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"changes: 14", "## login", "## read", "## logout", "now-accepted", ChangeExplanation[ChangeNowAccepted], "replay: read", "before: 4xx/anon  after: 2xx/anon"} {
		if !strings.Contains(out, want) {
			t.Errorf("diff output lacks %q:\n%s", want, out)
		}
	}
	var again strings.Builder
	_ = WriteSnapshotDiff(&again, base, cur, changes)
	if again.String() != out {
		t.Fatal("diff output is not deterministic")
	}
}

func TestDiffSnapshotsNoChangeAndIncomparable(t *testing.T) {
	a := mustSnapshot(t, toySession(), "c1")
	b := mustSnapshot(t, toySessionRenumbered(), "c2")
	changes, err := DiffSnapshots(a, b, okClassify)
	if err != nil || len(changes) != 0 {
		t.Fatalf("same machine: %v %v", changes, err)
	}
	var w strings.Builder
	_ = WriteSnapshotDiff(&w, a, b, changes)
	if !strings.Contains(w.String(), "no changes") {
		t.Fatalf("no-change output: %s", w.String())
	}
	m := toySession()
	m.Inputs = []string{"login", "read", "refresh"}
	c := mustSnapshot(t, m, "")
	if _, err := DiffSnapshots(a, c, okClassify); err == nil {
		t.Fatal("different alphabets compared")
	}
	d, _ := NewSnapshot(toySession(), []string{"other-probe"}, "")
	if _, err := DiffSnapshots(a, d, okClassify); err == nil {
		t.Fatal("different probes compared")
	}
}

func pos(in []string, s string) int {
	for i, x := range in {
		if x == s {
			return i
		}
	}
	return -1
}
