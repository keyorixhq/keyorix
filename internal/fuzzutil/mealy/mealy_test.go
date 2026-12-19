package mealy

import (
	"bytes"
	"strings"
	"testing"
)

// spec builds a machine from "state input -> next output" lines; the first
// state named is initial, unlisted transitions are self-loops with output
// def. It keeps the toy machines below readable as tables.
func spec(t *testing.T, inputs []string, def string, lines ...string) *Machine {
	t.Helper()
	m := &Machine{Inputs: inputs}
	ids := map[string]int{}
	state := func(n string) int {
		if id, ok := ids[n]; ok {
			return id
		}
		id := len(m.Names)
		ids[n] = id
		m.Names = append(m.Names, n)
		m.Next = append(m.Next, make([]int, len(inputs)))
		m.Out = append(m.Out, make([]string, len(inputs)))
		m.Source = append(m.Source, make([]string, len(inputs)))
		for a := range inputs {
			m.Next[id][a], m.Out[id][a] = id, def
		}
		return id
	}
	for _, ln := range lines {
		f := strings.Fields(ln)
		if len(f) != 5 || f[2] != "->" {
			t.Fatalf("bad spec line %q", ln)
		}
		from, to := state(f[0]), state(f[3])
		a, err := ParseWord(inputs, f[1])
		if err != nil {
			t.Fatal(err)
		}
		m.Next[from][a[0]], m.Out[from][a[0]] = to, f[4]
		m.Source[from][a[0]] = "spec: " + ln
	}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	return m
}

var authInputs = []string{"login", "logout", "refresh", "whoami"}

// toyAuth is the intended model in the unit tests: refresh only works with a
// session, logout ends it.
func toyAuth(t *testing.T) *Machine {
	return spec(t, authInputs, "4xx",
		"anon login -> full 2xx",
		"anon whoami -> anon 4xx/anon",
		"full login -> full 2xx",
		"full logout -> anon 2xx",
		"full refresh -> full 2xx",
		"full whoami -> full 2xx/full",
	)
}

func acceptRefuse(intended, learned string) Kind {
	ok := func(s string) bool { return strings.HasPrefix(s, "2") }
	switch {
	case !ok(intended) && ok(learned):
		return ExtraTransition
	case ok(intended) && !ok(learned):
		return MissingTransition
	}
	return DifferentOutput
}

func learnOK(t *testing.T, sul SUL, inputs []string, cfg Config) *Result {
	t.Helper()
	res, err := Learn(sul, inputs, cfg)
	if err != nil {
		t.Fatalf("Learn: %v", err)
	}
	return res
}

func defaultCfg(ref *Machine) Config {
	return Config{
		Budget:       Budget{MaxQueries: 20000},
		RecheckEvery: 50,
		Eq:           EqConfig{Seed: 1, RandomWalks: 300, MaxWalkLen: 6, Reference: ref},
	}
}

func TestLearnRecoversToyMachine(t *testing.T) {
	want := toyAuth(t)
	res := learnOK(t, MachineSUL(want), authInputs, defaultCfg(nil))
	if !res.Complete || res.Nondet != nil {
		t.Fatalf("complete=%v stop=%q", res.Complete, res.StopReason)
	}
	if got := res.Hypothesis.NumStates(); got != 2 {
		t.Fatalf("learned %d states, want 2", got)
	}
	diffs, err := Diff(res.Hypothesis, want, acceptRefuse)
	if err != nil {
		t.Fatal(err)
	}
	if len(diffs) != 0 {
		t.Fatalf("clean control: want no differences, got %+v", diffs)
	}
}

// TestLearnNeedsCounterexample: a combination lock whose initial table looks
// like one state; only counterexample processing can find the other states.
func TestLearnNeedsCounterexample(t *testing.T) {
	in := []string{"a", "b"}
	lock := spec(t, in, "no",
		"s0 a -> s1 no", "s0 b -> s0 no",
		"s1 a -> s1 no", "s1 b -> s2 no",
		"s2 a -> s1 no", "s2 b -> s3 no",
		"s3 a -> s0 open", "s3 b -> s0 no",
	)
	res := learnOK(t, MachineSUL(lock), in, defaultCfg(nil))
	if !res.Complete {
		t.Fatalf("incomplete: %s", res.StopReason)
	}
	if res.Rounds < 2 {
		t.Fatalf("rounds = %d; the lock must need at least one counterexample", res.Rounds)
	}
	if diffs, _ := Diff(res.Hypothesis, lock, nil); len(diffs) != 0 {
		t.Fatalf("lock not recovered: %+v", diffs)
	}
}

// TestPlantedExtraTransitionIsReported is the red proof for the diff: the
// system accepts refresh without a session, which the intended model refuses,
// and the report must name it with its shortest replay. The clean control is
// TestLearnRecoversToyMachine (same intended model, zero differences).
func TestPlantedExtraTransitionIsReported(t *testing.T) {
	intended := toyAuth(t)
	planted := toyAuth(t)
	planted.Next[0][2], planted.Out[0][2] = 1, "2xx" // anon refresh -> full
	res := learnOK(t, MachineSUL(planted), authInputs, defaultCfg(intended))
	diffs, err := Diff(res.Hypothesis, intended, acceptRefuse)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, d := range diffs {
		if d.Kind == ExtraTransition && Words(authInputs, d.Word) == "refresh" {
			found = true
			if d.Learned != "2xx" || d.Intended != "4xx" || d.IntendedState != "anon" {
				t.Errorf("wrong detail: %+v", d)
			}
		}
	}
	if !found {
		t.Fatalf("planted anon->refresh not reported; diffs: %+v", diffs)
	}
}

// TestExtraStateIsReported: the system has a lockout state after two bad
// logins that the intended model lacks.
func TestExtraStateIsReported(t *testing.T) {
	in := []string{"login", "bad", "whoami"}
	intended := spec(t, in, "4xx",
		"anon login -> full 2xx", "anon bad -> anon 401", "full whoami -> full 2xx")
	sys := spec(t, in, "4xx",
		"anon login -> full 2xx", "anon bad -> warn 401",
		"warn login -> full 2xx", "warn bad -> locked 401",
		"locked login -> locked 429", "locked bad -> locked 429",
		"full whoami -> full 2xx")
	res := learnOK(t, MachineSUL(sys), in, defaultCfg(intended))
	if res.Hypothesis.NumStates() != 4 {
		t.Fatalf("learned %d states, want 4", res.Hypothesis.NumStates())
	}
	diffs, err := Diff(res.Hypothesis, intended, acceptRefuse)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[Kind][]string{}
	for _, d := range diffs {
		kinds[d.Kind] = append(kinds[d.Kind], Words(in, d.Word))
	}
	// anon, warn and locked all lock out eventually, so none of them is
	// equivalent to the intended anon (which never does); that intended
	// state is in turn missing from the system.
	if len(kinds[ExtraState]) != 3 || len(kinds[MissingState]) != 1 {
		t.Fatalf("want 3 extra states and 1 missing, got %q", kinds)
	}
	if got := kinds[MissingTransition]; len(got) != 1 || got[0] != "bad bad login" {
		t.Fatalf("want one missing transition 'bad bad login', got %q", kinds)
	}
}

// TestNondeterminismIsReportedNotLooped: a system that answers one transition
// differently on alternate executions must stop the learner with a report.
func TestNondeterminismIsReportedNotLooped(t *testing.T) {
	m := toyAuth(t)
	calls := 0
	sul := SULFunc(func(w []int) ([]string, error) {
		outs, _ := m.Run(w)
		for i, a := range w {
			if a == 3 && i > 0 && w[i-1] == 0 { // login whoami
				calls++
				if calls%2 == 0 {
					outs[i] = "5xx"
				}
			}
		}
		return outs, nil
	})
	cfg := defaultCfg(nil)
	cfg.RecheckEvery = 1
	res := learnOK(t, sul, authInputs, cfg)
	if res.Complete || res.Nondet == nil {
		t.Fatalf("want nondeterminism stop, got complete=%v stop=%q", res.Complete, res.StopReason)
	}
	if len(res.Nondet.Observed) != 2 {
		t.Fatalf("want 2 distinct answers, got %+v", res.Nondet.Observed)
	}
	if !strings.Contains(Words(authInputs, res.Nondet.Word), "login whoami") {
		t.Fatalf("nondeterministic word %q does not contain the flaky step", Words(authInputs, res.Nondet.Word))
	}
}

func TestBudgetStopsWithPartialResult(t *testing.T) {
	in := []string{"a", "b"}
	lock := spec(t, in, "no",
		"s0 a -> s1 no", "s1 b -> s2 no", "s2 b -> s3 no", "s3 a -> s0 open")
	cfg := defaultCfg(nil)
	cfg.Budget.MaxQueries = 12
	res := learnOK(t, MachineSUL(lock), in, cfg)
	if res.Complete || res.StopReason == "" {
		t.Fatalf("want budget stop, got complete=%v stop=%q", res.Complete, res.StopReason)
	}
	if res.Stats.Queries > 12 {
		t.Fatalf("executed %d queries over a budget of 12", res.Stats.Queries)
	}
}

// TestReportDeterministicForFixedSeed: two runs with the same seed write the
// same bytes (acceptance criterion), and a different seed still finds the
// same differences.
func TestReportDeterministicForFixedSeed(t *testing.T) {
	render := func(seed uint64) string {
		intended := toyAuth(t)
		planted := toyAuth(t)
		planted.Next[0][2], planted.Out[0][2] = 1, "2xx"
		planted.Out[1][1] = "204" // full logout answers 204
		cfg := defaultCfg(intended)
		cfg.Eq.Seed = seed
		res := learnOK(t, MachineSUL(planted), authInputs, cfg)
		diffs, err := Diff(res.Hypothesis, intended, acceptRefuse)
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if err := WriteDiff(&b, res, intended, diffs, nil); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	a, b := render(7), render(7)
	if a != b {
		t.Fatalf("same seed, different reports:\n%s\n---\n%s", a, b)
	}
	if !strings.Contains(a, "extra-transition") || !strings.Contains(a, "replay:   refresh\n") {
		t.Fatalf("report misses the planted transition:\n%s", a)
	}
	// Two first divergences (refresh, login logout); since both change an
	// output, no learned state is equivalent to an intended one, so the two
	// learned states are also extra and the two intended ones missing.
	if !strings.Contains(a, "## Differences: 6") || strings.Count(a, "extra-state") != 2 {
		t.Fatalf("want 2 transition and 4 state differences:\n%s", a)
	}
}

func TestOracleCacheAndStats(t *testing.T) {
	m := toyAuth(t)
	o := NewOracle(MachineSUL(m), Budget{}, 0)
	w, _ := ParseWord(authInputs, "login whoami logout")
	if _, err := o.Query(w); err != nil {
		t.Fatal(err)
	}
	if _, err := o.Query(w[:2]); err != nil {
		t.Fatal(err)
	}
	if o.Stats.Queries != 1 || o.Stats.CacheHits != 1 || o.Stats.Symbols != 3 {
		t.Fatalf("stats = %+v", o.Stats)
	}
	var b bytes.Buffer
	if err := WriteStats(&b, o.Stats); err != nil || !strings.Contains(b.String(), "executed queries: 1") {
		t.Fatalf("WriteStats: %v %q", err, b.String())
	}
}

func TestValidateRejectsMalformed(t *testing.T) {
	m := toyAuth(t)
	m.Next[1][0] = 5
	if m.Validate() == nil {
		t.Fatal("out-of-range successor accepted")
	}
	if (&Machine{}).Validate() == nil {
		t.Fatal("empty machine accepted")
	}
	if _, err := ParseWord(authInputs, "login nope"); err == nil {
		t.Fatal("unknown symbol accepted")
	}
	if _, err := Diff(toyAuth(t), &Machine{Inputs: []string{"x"}}, nil); err == nil {
		t.Fatal("different alphabets accepted")
	}
}
