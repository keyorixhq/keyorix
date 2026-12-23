package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestClassFromTrials(t *testing.T) {
	cfg := classifyConfig{Trials: 10, Lo: 0.2, Hi: 0.8}
	cases := []struct {
		k, t, timeouts int
		want           Class
	}{
		{0, 10, 0, ClassNever},
		{0, 10, 1, ClassTimeout},
		{1, 10, 0, ClassRareFuzz},
		{2, 10, 0, ClassHard}, // lo is inclusive
		{5, 10, 0, ClassHard},
		{8, 10, 0, ClassHard}, // hi is inclusive
		{9, 10, 0, ClassEasyFuzz},
		{10, 10, 0, ClassEasyFuzz},
		{1, 5, 0, ClassHard},  // 0.2 at another T
		{4, 5, 0, ClassHard},  // 0.8 at another T
		{7, 10, 0, ClassHard}, // 0.7: float noise must not matter
		{3, 10, 2, ClassHard}, // timeouts count as non-kills but do not hide a kill
		{10, 10, 0, ClassEasyFuzz},
	}
	for _, tc := range cases {
		if got := cfg.classFromTrials(tc.k, tc.t, tc.timeouts); got != tc.want {
			t.Errorf("k=%d t=%d timeouts=%d: got %s want %s", tc.k, tc.t, tc.timeouts, got, tc.want)
		}
	}
	// hi = 1 makes "always killed" HARD-eligible; the bounds are the user's call.
	if got := (classifyConfig{Trials: 4, Lo: 0.25, Hi: 1}).classFromTrials(4, 4, 0); got != ClassHard {
		t.Errorf("hi=1, k=T: got %s want HARD", got)
	}
}

func TestValidateClassifyFlags(t *testing.T) {
	bad := []options{
		{summary: true},
		{emitHard: "x.json"},
		{hardList: "x.json"},
		{classify: true, trials: 0, hardLo: 0.2, hardHi: 0.8},
		{classify: true, trials: 10, hardLo: 0, hardHi: 0.8},
		{classify: true, trials: 10, hardLo: 0.9, hardHi: 0.8},
		{classify: true, trials: 10, hardLo: 0.2, hardHi: 1.5},
	}
	for i, o := range bad {
		if err := validateClassifyFlags(o); err == nil {
			t.Errorf("case %d: accepted %+v, want an error", i, o)
		}
	}
	good := []options{{}, {classify: true, trials: 10, hardLo: 0.2, hardHi: 0.8, summary: true, emitHard: "x"}}
	for i, o := range good {
		if err := validateClassifyFlags(o); err != nil {
			t.Errorf("case %d: rejected %+v: %v", i, o, err)
		}
	}
}

func TestMutantID_StableAndSensitive(t *testing.T) {
	m := Mutation{File: "a.go", Func: "F", Line: 3, Op: "negate-cond", Orig: "x", New: "!(x)"}
	again := m
	if mutantID(m) != mutantID(again) {
		t.Fatal("id not deterministic")
	}
	m2 := m
	m2.Line = 4
	m3 := m
	m3.New = "!(y)"
	if mutantID(m) == mutantID(m2) || mutantID(m) == mutantID(m3) {
		t.Error("id does not change with line or replacement")
	}
}

// toyMutant returns the toy mutation in func fn with operator op and replacement
// newText.
func toyMutant(t *testing.T, root, fn, op, newText string) Mutation {
	t.Helper()
	muts, err := collectMutations(root, root, map[string]bool{fn: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range muts {
		if m.Op == op && (newText == "" || m.New == newText) {
			return m
		}
	}
	t.Fatalf("no %s mutant with replacement %q in %s", op, newText, fn)
	return Mutation{}
}

// TestFrozenList_RoundTripAndRefusals: only HARD mutants are written; the list
// loads and verifies against the tree it came from; it is refused when the
// mutated file, another source file, or the package differs, when empty, and
// when a mutant is no longer produced.
func TestFrozenList_RoundTripAndRefusals(t *testing.T) {
	root := toyModuleCopy(t)
	hard := toyMutant(t, root, "Bucket", "bound-const", "0")
	easy := toyMutant(t, root, "Bucket", "negate-cond", "")
	src, err := sourceHash(root)
	if err != nil {
		t.Fatal(err)
	}
	fh := func(m Mutation) string {
		b, err := os.ReadFile(m.Abs)
		if err != nil {
			t.Fatal(err)
		}
		return hashBytes(b)
	}
	mk := func(m Mutation, c Class, k int) MutantReport {
		return MutantReport{ID: mutantID(m), Target: "FuzzBucket", File: m.File, Line: m.Line, Func: m.Func, Operator: m.Op,
			Orig: m.Orig, New: m.New, SourceHash: fh(m), Class: c, K: k, T: 10}
	}
	rep := ClassifyReport{Package: ".", Trials: 10, HardLo: 0.2, HardHi: 0.8, SourceHash: src, Runs: []ClassifyRun{{
		Target: "FuzzBucket", Results: []MutantReport{mk(hard, ClassHard, 4), mk(easy, ClassSeedKilled, 0)},
	}}}
	fl := newFrozenList(rep)
	if len(fl.Mutants) != 1 || fl.Mutants[0].ID != mutantID(hard) {
		t.Fatalf("frozen list = %+v, want only the HARD mutant", fl.Mutants)
	}
	path := filepath.Join(t.TempDir(), "hard.json")
	if err := writeJSON(path, fl); err != nil {
		t.Fatal(err)
	}
	got, err := loadFrozenList(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := got.verify(root, root, "."); err != nil {
		t.Fatalf("verify against the source tree: %v", err)
	}
	all, err := collectMutations(root, root, nil)
	if err != nil {
		t.Fatal(err)
	}
	ms, err := got.mutantsFor(all, "FuzzBucket")
	if err != nil || len(ms) != 1 || mutantID(ms[0]) != mutantID(hard) {
		t.Fatalf("mutantsFor = %v, %v", ms, err)
	}
	if _, err := got.mutantsFor(all, "FuzzOther"); err == nil {
		t.Error("mutantsFor accepted a target with no entries")
	}
	if err := got.verify(root, root, "other/pkg"); err == nil {
		t.Error("verify accepted a different package")
	}

	// Another source file changes: list-level hash differs.
	extra := filepath.Join(root, "extra.go")
	if err := os.WriteFile(extra, []byte("package toy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := got.verify(root, root, "."); err == nil || !strings.Contains(err.Error(), "source hash") {
		t.Errorf("verify after adding a source file: %v, want a source hash error", err)
	}
	if err := os.Remove(extra); err != nil {
		t.Fatal(err)
	}
	// A test-file or seed change must NOT refuse: arms differ there.
	if err := os.WriteFile(filepath.Join(root, "arm_test.go"), []byte("package toy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := got.verify(root, root, "."); err != nil {
		t.Errorf("verify refused a harness-only change: %v", err)
	}

	// The mutated file itself changes.
	b, _ := os.ReadFile(hard.Abs)
	if err := os.WriteFile(hard.Abs, append(b, []byte("\n// edited\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := got.verify(root, root, "."); err == nil || !strings.Contains(err.Error(), "source hash") {
		t.Errorf("verify after editing the mutated file: %v, want a source hash error", err)
	}

	// Empty list and wrong version are refused at load.
	empty := filepath.Join(t.TempDir(), "empty.json")
	if err := writeJSON(empty, newFrozenList(ClassifyReport{Package: "."})); err != nil {
		t.Fatal(err)
	}
	if _, err := loadFrozenList(empty); err == nil {
		t.Error("loadFrozenList accepted an empty list")
	}
	fl.Version = 99
	badv := filepath.Join(t.TempDir(), "v.json")
	if err := writeJSON(badv, fl); err != nil {
		t.Fatal(err)
	}
	if _, err := loadFrozenList(badv); err == nil {
		t.Error("loadFrozenList accepted an unknown version")
	}
	// A vanished mutant is reported, not skipped.
	fl.Mutants[0].ID = "deadbeefdead"
	if _, err := fl.mutantsFor(all, "FuzzBucket"); err == nil {
		t.Error("mutantsFor skipped an entry the mutator no longer produces")
	}
}

// TestClassifyMutant_SeedKilledVsFuzzOnly is the integration proof on the toy:
// a branch-flip mutant is killed by the seeds alone (no fuzz trial spent), a
// threshold-moving mutant survives the seeds and is killed by fuzzing.
func TestClassifyMutant_SeedKilledVsFuzzOnly(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping fuzz-trial integration test in -short mode")
	}
	root := toyModuleCopy(t)
	env := Env{ModuleRoot: root, FuzzTime: 3 * time.Second, Parallel: 1, Nice: 10, GOMAXPROCS: 2}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	if ok, detail := env.baselineGreen(ctx, "FuzzBucket"); !ok {
		t.Fatalf("baseline not green:\n%s", detail)
	}
	cfg := classifyConfig{Trials: 3, Lo: 0.2, Hi: 0.8, StopAtSeed: true}
	logf := func(string, ...any) {}

	seedKilled := toyMutant(t, root, "Bucket", "negate-cond", "")
	r := classifyMutant(ctx, env, "FuzzBucket", seedKilled, "h", cfg, logf)
	if r.Class != ClassSeedKilled || !r.SeedKilled || len(r.Trials) != 0 || r.T != 0 {
		t.Errorf("negate-cond: class=%s seed_killed=%v trials=%d T=%d, want SEED-KILLED with no trials\n%s", r.Class, r.SeedKilled, len(r.Trials), r.T, r.Detail)
	}

	fuzzOnly := toyMutant(t, root, "Bucket", "bound-const", "0")
	r = classifyMutant(ctx, env, "FuzzBucket", fuzzOnly, "h", cfg, logf)
	if r.SeedKilled {
		t.Errorf("threshold mutant was killed by the seeds alone:\n%s", r.Detail)
	}
	if r.T != 3 || len(r.Trials) != 3 {
		t.Errorf("T=%d trials=%d, want 3", r.T, len(r.Trials))
	}
	if r.K < 1 || (r.Class != ClassHard && r.Class != ClassEasyFuzz) {
		t.Errorf("threshold mutant: class=%s k=%d/%d, want a fuzz kill (HARD or EASY-FUZZ)", r.Class, r.K, r.T)
	}
	for i, tr := range r.Trials {
		if tr.Verdict == Killed && tr.Seconds <= 0 {
			t.Errorf("trial %d killed with non-positive time", i)
		}
	}
	// The mutated file is restored and no crasher is left behind.
	if left, _ := os.ReadDir(filepath.Join(root, "testdata", "fuzz", "FuzzBucket")); len(left) > 0 {
		t.Errorf("%d crasher file(s) left in testdata/fuzz/FuzzBucket", len(left))
	}
	b, _ := os.ReadFile(fuzzOnly.Abs)
	if !strings.Contains(string(b), "a > 100") {
		t.Error("mutated source was not restored")
	}
}

// TestRun_ClassifyWritesReportSummaryAndFrozenList drives -classify through
// run(): JSON report fields, summary table, a frozen list that only holds HARD
// mutants, and a second run from that list.
func TestRun_ClassifyWritesReportSummaryAndFrozenList(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping fuzz-trial integration test in -short mode")
	}
	mod := toyModuleCopy(t)
	dir := t.TempDir()
	out, hard := filepath.Join(dir, "c.json"), filepath.Join(dir, "hard.json")
	o := options{
		module: mod, pkg: ".", targets: "FuzzBucket", funcs: "Bucket", fuzztime: 2 * time.Second,
		max: 2, seed: 1, parallel: 1, nice: 10, gomaxp: 2, out: out,
		classify: true, trials: 2, hardLo: 0.2, hardHi: 0.8, summary: true, emitHard: hard,
	}
	if err := run(o); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var rep ClassifyReport
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Mode != "classify" || rep.Trials != 2 || len(rep.Runs) != 1 || len(rep.Runs[0].Results) != 2 {
		t.Fatalf("unexpected report: %+v", rep)
	}
	hardWant := 0
	for _, r := range rep.Runs[0].Results {
		if r.ID == "" || r.Location == "" || r.Operator == "" || r.Class == "" || r.SourceHash == "" {
			t.Errorf("incomplete mutant record: %+v", r)
		}
		if r.Class == ClassSeedKilled && (len(r.Trials) != 0 || r.T != 0) {
			t.Errorf("SEED-KILLED mutant spent trials: %+v", r)
		}
		if r.Class == ClassHard {
			hardWant++
		}
	}
	fl, err := os.ReadFile(hard)
	if err != nil {
		t.Fatal(err)
	}
	var list FrozenList
	if err := json.Unmarshal(fl, &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Mutants) != hardWant {
		t.Errorf("frozen list has %d mutants, report has %d HARD", len(list.Mutants), hardWant)
	}
}

// toyFrozenList writes a valid one-mutant frozen list for the toy copy at mod
// (the threshold-moving Bucket mutant) and returns its path and the mutant.
func toyFrozenList(t *testing.T, mod string) (string, Mutation) {
	t.Helper()
	m := toyMutant(t, mod, "Bucket", "bound-const", "0")
	b, err := os.ReadFile(m.Abs)
	if err != nil {
		t.Fatal(err)
	}
	src, err := sourceHash(mod)
	if err != nil {
		t.Fatal(err)
	}
	fl := FrozenList{Version: frozenListVersion, Package: ".", SourceHash: src, Mutants: []FrozenEntry{{
		ID: mutantID(m), Target: "FuzzBucket", File: m.File, Line: m.Line, Func: m.Func, Operator: m.Op, Orig: m.Orig, New: m.New,
		SourceHash: hashBytes(b),
	}}}
	path := filepath.Join(t.TempDir(), "hard.json")
	if err := writeJSON(path, fl); err != nil {
		t.Fatal(err)
	}
	return path, m
}

// TestRun_HardListRefusesChangedSource: with a frozen list, run() refuses when
// the code under test differs, before running anything.
func TestRun_HardListRefusesChangedSource(t *testing.T) {
	mod := toyModuleCopy(t)
	path, m := toyFrozenList(t, mod)
	b, _ := os.ReadFile(m.Abs)
	if err := os.WriteFile(m.Abs, append(b, []byte("\nvar _ = 1\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	err := run(options{module: mod, pkg: ".", targets: "FuzzBucket", fuzztime: time.Second,
		classify: true, trials: 2, hardLo: 0.2, hardHi: 0.8, hardList: path})
	if err == nil || !strings.Contains(err.Error(), "source hash") {
		t.Fatalf("run with a stale frozen list: %v, want a source hash refusal", err)
	}
}

// TestRun_HardListRunsExactlyTheFrozenMutants: -hard-list ignores sampling and
// runs the listed mutant with T trials.
func TestRun_HardListRunsExactlyTheFrozenMutants(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping fuzz-trial integration test in -short mode")
	}
	mod := toyModuleCopy(t)
	path, m := toyFrozenList(t, mod)
	out := filepath.Join(t.TempDir(), "arm.json")
	err := run(options{module: mod, pkg: ".", targets: "FuzzBucket", fuzztime: 2 * time.Second, max: 5, seed: 9,
		parallel: 1, nice: 10, gomaxp: 2, out: out,
		classify: true, trials: 2, hardLo: 0.2, hardHi: 0.8, hardList: path})
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var rep ClassifyReport
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Runs) != 1 || len(rep.Runs[0].Results) != 1 {
		t.Fatalf("report = %+v, want exactly the one frozen mutant", rep.Runs)
	}
	if r := rep.Runs[0].Results[0]; r.ID != mutantID(m) || r.T != 2 {
		t.Errorf("result id=%s T=%d, want %s with 2 trials", r.ID, r.T, mutantID(m))
	}
}
