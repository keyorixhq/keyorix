package main

// Classification mode: for each sampled mutant, separate "the seed corpus
// already kills it" from "fuzzing kills it, sometimes". Only the latter can
// measure a fuzzing improvement (see docs/fuzzing/hard-mutant-benchmark.md).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Class is the outcome of classifying one (mutant, target) pair.
type Class string

const (
	// ClassSeedKilled: replaying the seed corpus alone fails; no fuzz trial is spent.
	ClassSeedKilled Class = "SEED-KILLED"
	// ClassHard: killed in a fraction k/T of trials between -hard-lo and -hard-hi.
	ClassHard Class = "HARD"
	// ClassEasyFuzz: killed in more than -hard-hi of the trials.
	ClassEasyFuzz Class = "EASY-FUZZ"
	// ClassRareFuzz: killed in 0 < k/T < -hard-lo. Not part of the brief's class
	// list, but a mutant killed 1 time in 10 must land somewhere; it is too rare
	// to benchmark at this T and is never emitted as HARD.
	ClassRareFuzz Class = "RARE-FUZZ"
	// ClassNever: no trial killed it.
	ClassNever Class = "NEVER"
	// ClassEquivalent: NEVER, and with -equiv the mutated line is not covered by
	// the unit suite.
	ClassEquivalent Class = "EQUIVALENT-SUSPECTED"
	ClassTimeout    Class = "TIMEOUT"
	ClassBuildFail  Class = "BUILD-FAIL"
	ClassError      Class = "ERROR"
)

// classOrder is the row order of the -summary table.
var classOrder = []Class{ClassSeedKilled, ClassHard, ClassEasyFuzz, ClassRareFuzz, ClassNever, ClassEquivalent, ClassTimeout, ClassBuildFail, ClassError}

// frozenListVersion is bumped when the frozen-list format changes.
const frozenListVersion = 1

type classifyConfig struct {
	Trials int
	Lo, Hi float64
	// StopAtSeed: a seed-only kill ends the mutant without fuzz trials. Off in
	// -hard-list mode, where every arm of an A/B must get the same T trials.
	StopAtSeed bool
}

func (c classifyConfig) validate() error {
	if c.Trials < 1 {
		return fmt.Errorf("-trials must be >= 1, got %d", c.Trials)
	}
	if !(c.Lo > 0 && c.Lo <= c.Hi && c.Hi <= 1) {
		return fmt.Errorf("need 0 < -hard-lo <= -hard-hi <= 1, got lo=%v hi=%v", c.Lo, c.Hi)
	}
	return nil
}

// validateClassifyFlags rejects classification-only flags without -classify, so
// a typo cannot silently run the plain mode and write no frozen list.
func validateClassifyFlags(o options) error {
	if !o.classify {
		if o.summary || o.emitHard != "" || o.hardList != "" {
			return errors.New("-summary, -emit-hard and -hard-list require -classify")
		}
		return nil
	}
	return classifyConfig{Trials: o.trials, Lo: o.hardLo, Hi: o.hardHi}.validate()
}

// classFromTrials classifies a mutant that survived the seed pass from its trial
// tallies: k kills, t trials, timeouts of those t that hit the wall timeout.
func (c classifyConfig) classFromTrials(k, t, timeouts int) Class {
	if k == 0 {
		if timeouts > 0 {
			return ClassTimeout // cannot call it NEVER when a trial never finished
		}
		return ClassNever
	}
	const eps = 1e-9
	f := float64(k) / float64(t)
	switch {
	case f > c.Hi+eps:
		return ClassEasyFuzz
	case f >= c.Lo-eps:
		return ClassHard
	default:
		return ClassRareFuzz
	}
}

// TrialResult is one fuzz trial. Seconds is the wall time of the go test
// invocation; for a killed trial the fuzz process exits at the first failure, so
// it is the time to first kill plus test-binary startup.
type TrialResult struct {
	Verdict Verdict `json:"verdict"`
	Seconds float64 `json:"seconds"`
}

// MutantReport is the per-mutant record of the classification JSON.
type MutantReport struct {
	ID          string        `json:"id"`
	Target      string        `json:"target"`
	Location    string        `json:"location"` // file:line
	File        string        `json:"file"`
	Line        int           `json:"line"`
	Func        string        `json:"func"`
	Operator    string        `json:"operator"`
	Orig        string        `json:"orig"`
	New         string        `json:"new"`
	SourceHash  string        `json:"source_hash"`
	Class       Class         `json:"class"`
	K           int           `json:"k"`
	T           int           `json:"T"`
	SeedKilled  bool          `json:"seed_killed"`
	SeedSeconds float64       `json:"seed_seconds"`
	Trials      []TrialResult `json:"trials,omitempty"`
	Detail      string        `json:"detail,omitempty"`
}

// ClassifyRun is one target's classification.
type ClassifyRun struct {
	Target  string         `json:"target"`
	Package string         `json:"package"`
	Mutants int            `json:"mutants"`
	Counts  map[Class]int  `json:"counts"`
	Results []MutantReport `json:"results"`
}

// ClassifyReport is the JSON artefact of -classify -out.
type ClassifyReport struct {
	Mode        string        `json:"mode"`
	Package     string        `json:"package"`
	FuzzTime    string        `json:"fuzztime"`
	Seed        int64         `json:"seed"`
	Trials      int           `json:"trials"`
	HardLo      float64       `json:"hard_lo"`
	HardHi      float64       `json:"hard_hi"`
	HardList    string        `json:"hard_list,omitempty"`
	SourceHash  string        `json:"source_hash"`
	HarnessHash string        `json:"harness_hash"`
	Generated   string        `json:"generated"`
	Runs        []ClassifyRun `json:"runs"`
}

// mutantID is a stable identifier derived from what the mutant is, so a line
// shift or a changed fragment gives a different id.
func mutantID(m Mutation) string {
	h := sha256.Sum256(fmt.Appendf(nil, "%s\x00%s\x00%d\x00%s\x00%s\x00%s", m.File, m.Func, m.Line, m.Op, m.Orig, m.New))
	return hex.EncodeToString(h[:6])
}

func hashBytes(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// treeHash hashes the files of pkgDir (not recursive) selected by keep, in name
// order, so an added, removed or edited file changes it.
func treeHash(pkgDir string, keep func(name string) bool) (string, error) {
	entries, err := os.ReadDir(pkgDir)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	for _, en := range entries {
		if !en.Type().IsRegular() || !keep(en.Name()) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(pkgDir, en.Name())) // #nosec G304 -- file of the tool's own scratch copy, listed from pkgDir
		if err != nil {
			return "", err
		}
		_, _ = fmt.Fprintf(h, "%s\x00%d\x00", en.Name(), len(b))
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// sourceHash covers the code that gets mutated: the non-test .go files of the
// package. Experiment arms may change tests and seeds, never this.
func sourceHash(pkgDir string) (string, error) {
	return treeHash(pkgDir, func(n string) bool {
		return strings.HasSuffix(n, ".go") && !strings.HasSuffix(n, "_test.go")
	})
}

// harnessHash covers the test files and the committed fuzz seed corpus. It is
// recorded for information only: an experiment arm is expected to differ here.
func harnessHash(pkgDir string) (string, error) {
	h, err := treeHash(pkgDir, func(n string) bool { return strings.HasSuffix(n, "_test.go") })
	if err != nil {
		return "", err
	}
	sum := sha256.New()
	sum.Write([]byte(h))
	corpus := filepath.Join(pkgDir, "testdata", "fuzz")
	var files []string
	_ = filepath.WalkDir(corpus, func(p string, d os.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			files = append(files, p)
		}
		return nil
	})
	sort.Strings(files)
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- seed file of the tool's own scratch copy, found by its own walk
		if err != nil {
			return "", err
		}
		rel, _ := filepath.Rel(corpus, f)
		_, _ = fmt.Fprintf(sum, "%s\x00%d\x00", filepath.ToSlash(rel), len(b))
		sum.Write(b)
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// FrozenEntry is one HARD mutant of a frozen list.
type FrozenEntry struct {
	ID         string `json:"id"`
	Target     string `json:"target"`
	File       string `json:"file"`
	Line       int    `json:"line"`
	Func       string `json:"func"`
	Operator   string `json:"operator"`
	Orig       string `json:"orig"`
	New        string `json:"new"`
	SourceHash string `json:"source_hash"` // sha256 of File as it was when selected
	// Selection-time tallies, for regression-to-the-mean checks; not a target.
	SelK      int `json:"selection_k"`
	SelTrials int `json:"selection_trials"`
}

// FrozenList is the HARD list a later A/B reads.
type FrozenList struct {
	Version    int           `json:"version"`
	Package    string        `json:"package"`
	Generated  string        `json:"generated"`
	FuzzTime   string        `json:"fuzztime"`
	Trials     int           `json:"trials"`
	HardLo     float64       `json:"hard_lo"`
	HardHi     float64       `json:"hard_hi"`
	Seed       int64         `json:"seed"`
	SourceHash string        `json:"source_hash"` // all non-test .go files of the package
	Mutants    []FrozenEntry `json:"mutants"`
}

func newFrozenList(rep ClassifyReport) FrozenList {
	fl := FrozenList{
		Version: frozenListVersion, Package: rep.Package, Generated: rep.Generated, FuzzTime: rep.FuzzTime,
		Trials: rep.Trials, HardLo: rep.HardLo, HardHi: rep.HardHi, Seed: rep.Seed, SourceHash: rep.SourceHash,
		Mutants: []FrozenEntry{},
	}
	for _, r := range rep.Runs {
		for _, m := range r.Results {
			if m.Class != ClassHard {
				continue
			}
			fl.Mutants = append(fl.Mutants, FrozenEntry{
				ID: m.ID, Target: m.Target, File: m.File, Line: m.Line, Func: m.Func, Operator: m.Operator,
				Orig: m.Orig, New: m.New, SourceHash: m.SourceHash, SelK: m.K, SelTrials: m.T,
			})
		}
	}
	return fl
}

func loadFrozenList(path string) (FrozenList, error) {
	var fl FrozenList
	b, err := os.ReadFile(path) // #nosec G304 -- operator-supplied path of a list this tool wrote
	if err != nil {
		return fl, fmt.Errorf("read frozen list: %w", err)
	}
	if err := json.Unmarshal(b, &fl); err != nil {
		return fl, fmt.Errorf("parse frozen list %s: %w", path, err)
	}
	if fl.Version != frozenListVersion {
		return fl, fmt.Errorf("frozen list %s has version %d, this tool reads version %d", path, fl.Version, frozenListVersion)
	}
	if len(fl.Mutants) == 0 {
		return fl, fmt.Errorf("frozen list %s is empty: nothing to run", path)
	}
	return fl, nil
}

// verify refuses a list whose source differs from the tree under test: the
// package must be the same, the non-test sources must hash the same, and every
// mutated file must hash the same as when the mutant was selected.
func (fl FrozenList) verify(moduleRoot, pkgDir, pkgRel string) error {
	if fl.Package != pkgRel {
		return fmt.Errorf("frozen list is for package %q, run is -pkg %q", fl.Package, pkgRel)
	}
	got, err := sourceHash(pkgDir)
	if err != nil {
		return err
	}
	if got != fl.SourceHash {
		return fmt.Errorf("source hash differs from the frozen list (list %s, tree %s): the code under test changed since the HARD list was selected; re-run selection, do not compare across sources", fl.SourceHash[:12], got[:12])
	}
	for _, e := range fl.Mutants {
		b, err := os.ReadFile(filepath.Join(moduleRoot, filepath.FromSlash(e.File))) // #nosec G304 -- file named by a list this tool wrote, joined onto the scratch copy
		if err != nil {
			return fmt.Errorf("frozen list mutant %s: %w", e.ID, err)
		}
		if h := hashBytes(b); h != e.SourceHash {
			return fmt.Errorf("source hash of %s differs from the frozen list (mutant %s): re-run selection", e.File, e.ID)
		}
	}
	return nil
}

// mutantsFor returns the collected mutations matching the list entries for
// target, in list order, or an error naming an entry that no longer exists.
func (fl FrozenList) mutantsFor(all []Mutation, target string) ([]Mutation, error) {
	byID := make(map[string]Mutation, len(all))
	for _, m := range all {
		byID[mutantID(m)] = m
	}
	var out []Mutation
	for _, e := range fl.Mutants {
		if e.Target != target {
			continue
		}
		m, ok := byID[e.ID]
		if !ok {
			return nil, fmt.Errorf("frozen mutant %s (%s:%d %s) is not produced by the mutator on this tree: re-run selection", e.ID, e.File, e.Line, e.Operator)
		}
		out = append(out, m)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("frozen list has no mutants for target %s", target)
	}
	return out, nil
}

// classifyMutant applies m to the copy, gates on compilation, runs the seed-only
// pass, then (unless the seeds already killed it and cfg.StopAtSeed) T fuzz
// trials, each with its own fuzz cache and with the crashers it wrote removed.
func classifyMutant(ctx context.Context, env Env, target string, m Mutation, srcHash string, cfg classifyConfig, logf func(format string, a ...any)) MutantReport {
	rep := MutantReport{
		ID: mutantID(m), Target: target, Location: fmt.Sprintf("%s:%d", m.File, m.Line), File: m.File, Line: m.Line,
		Func: m.Func, Operator: m.Op, Orig: m.Orig, New: m.New, SourceHash: srcHash,
	}
	restore, err := applyMutant(m)
	if err != nil {
		rep.Class, rep.Detail = ClassBuildFail, err.Error()
		return rep
	}
	defer restore()

	if ok, detail := env.buildOK(ctx); !ok {
		rep.Class, rep.Detail = ClassBuildFail, detail
		return rep
	}

	t0 := time.Now()
	sv, sd := env.runSeedOnly(ctx, target)
	rep.SeedSeconds = time.Since(t0).Seconds()
	switch sv {
	case Killed:
		rep.SeedKilled = true
		if cfg.StopAtSeed {
			rep.Class, rep.Detail = ClassSeedKilled, sd
			return rep
		}
	case Timeout:
		rep.Class, rep.Detail = ClassTimeout, sd
		return rep
	case BuildFail:
		rep.Class, rep.Detail = ClassBuildFail, sd
		return rep
	case Error:
		rep.Class, rep.Detail = ClassError, sd
		return rep
	}

	var timeouts int
	for i := 0; i < cfg.Trials; i++ {
		before := env.snapshotCorpus(target)
		v, d, secs := runTrial(ctx, env, target)
		env.restoreCorpus(target, before)
		if ctx.Err() != nil {
			rep.Class, rep.Detail = ClassError, "interrupted: "+ctx.Err().Error()
			return rep
		}
		rep.Trials = append(rep.Trials, TrialResult{Verdict: v, Seconds: secs})
		logf("    trial %d/%d %s (%.1fs)", i+1, cfg.Trials, v, secs)
		switch v {
		case Killed:
			rep.K++
		case Timeout:
			timeouts++
		case BuildFail:
			rep.Class, rep.Detail = ClassBuildFail, d
			return rep
		case Error:
			rep.Class, rep.Detail = ClassError, d
			return rep
		}
	}
	rep.T = len(rep.Trials)
	rep.Class = cfg.classFromTrials(rep.K, rep.T, timeouts)
	return rep
}

// runTrial runs one fuzz trial against an empty, private fuzz cache.
func runTrial(ctx context.Context, env Env, target string) (Verdict, string, float64) {
	dir, err := os.MkdirTemp("", "ko-oraclehealth-fuzzcache-*")
	if err != nil {
		return Error, "fuzz cache dir: " + err.Error(), 0
	}
	defer func() { _ = os.RemoveAll(dir) }()
	env.FuzzCacheDir = dir
	t0 := time.Now()
	v, d := env.runFuzz(ctx, target)
	return v, d, time.Since(t0).Seconds()
}

// runClassify is the -classify counterpart of the plain loop in runCtx. muts is
// the sampled set; with a frozen list (frozen != nil) the set is taken from it
// per target instead.
func runClassify(ctx context.Context, o options, env Env, pkgDir string, all, muts []Mutation, frozen *FrozenList, targets []string, cov map[string]map[int]bool, unitOK bool) error {
	cfg := classifyConfig{Trials: o.trials, Lo: o.hardLo, Hi: o.hardHi, StopAtSeed: frozen == nil}
	srcHash, err := sourceHash(pkgDir)
	if err != nil {
		return err
	}
	harness, err := harnessHash(pkgDir)
	if err != nil {
		return err
	}
	if frozen != nil {
		// An experiment arm legitimately changes tests and seeds; say so, once.
		fmt.Fprintf(os.Stderr, "harness hash %s (recorded in the report; arms are expected to differ here, not in the source hash)\n", harness[:12])
	}
	rep := ClassifyReport{
		Mode: "classify", Package: o.pkg, FuzzTime: o.fuzztime.String(), Seed: o.seed, Trials: o.trials,
		HardLo: o.hardLo, HardHi: o.hardHi, HardList: o.hardList, SourceHash: srcHash, HarnessHash: harness,
		Generated: time.Now().UTC().Format(time.RFC3339),
	}
	logf := func(format string, a ...any) {
		if o.verbose {
			fmt.Fprintf(os.Stderr, format+"\n", a...)
		}
	}
	fileHashes := map[string]string{}
	hashOf := func(m Mutation) string {
		if h, ok := fileHashes[m.Abs]; ok {
			return h
		}
		b, _ := os.ReadFile(m.Abs)
		h := hashBytes(b)
		fileHashes[m.Abs] = h
		return h
	}

	nonOracle := 0
	for _, target := range targets {
		fmt.Fprintf(os.Stderr, "\n=== target %s (classify, %d trials x %s) ===\n", target, o.trials, o.fuzztime)
		ok, detail := env.baselineGreen(ctx, target)
		if ctx.Err() != nil {
			return fmt.Errorf("interrupted (%v): no report written, results so far are incomplete", ctx.Err())
		}
		if !ok {
			fmt.Fprintf(os.Stderr, "BASELINE NOT GREEN for %s; skipping. detail:\n%s\n", target, detail)
			rep.Runs = append(rep.Runs, ClassifyRun{Target: target, Package: o.pkg, Counts: map[Class]int{}})
			continue
		}
		set := muts
		if frozen != nil {
			if set, err = frozen.mutantsFor(all, target); err != nil {
				return err
			}
		}
		run := ClassifyRun{Target: target, Package: o.pkg, Mutants: len(set), Counts: map[Class]int{}}
		for i, m := range set {
			r := classifyMutant(ctx, env, target, m, hashOf(m), cfg, logf)
			if ctx.Err() != nil {
				return fmt.Errorf("interrupted (%v): no report written, results so far are incomplete", ctx.Err())
			}
			if r.Class == ClassNever && o.equiv && unitOK && !lineCovered(cov, m.File, m.Line) {
				r.Class = ClassEquivalent
				r.Detail = "unit suite passes and mutated line uncovered by unit tests"
			}
			if r.Class == ClassError {
				nonOracle++
				fmt.Fprintf(os.Stderr, "ERROR detail for %s:\n%s\n", m.String(), r.Detail)
			}
			run.Counts[r.Class]++
			run.Results = append(run.Results, r)
			fmt.Fprintf(os.Stderr, "[%2d/%2d] %-20s k=%d/%d %s %s [%s]\n", i+1, len(set), r.Class, r.K, r.T, r.ID, r.Location, r.Operator)
		}
		rep.Runs = append(rep.Runs, run)
	}

	if o.out != "" {
		if err := writeJSON(o.out, rep); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "wrote %s\n", o.out)
	}
	if o.emitHard != "" {
		fl := newFrozenList(rep)
		if err := writeJSON(o.emitHard, fl); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "wrote %s: %d HARD mutant(s)\n", o.emitHard, len(fl.Mutants))
		if len(fl.Mutants) == 0 {
			fmt.Fprintln(os.Stderr, "WARNING: no HARD mutant found; a later A/B cannot run on an empty list (loadFrozenList refuses it). Try a longer or shorter -fuzztime, more -max, or other targets.")
		}
	}
	if o.summary {
		printClassSummary(rep)
	}
	if nonOracle > 0 {
		return fmt.Errorf("%d mutant run(s) failed for reasons unrelated to the oracle (class ERROR): the report is incomplete, fix the environment and re-run", nonOracle)
	}
	return nil
}

// printClassSummary prints a count-by-class table per target.
func printClassSummary(rep ClassifyReport) {
	fmt.Println()
	fmt.Printf("class summary (trials=%d fuzztime=%s HARD = kill fraction in [%g, %g])\n", rep.Trials, rep.FuzzTime, rep.HardLo, rep.HardHi)
	for _, r := range rep.Runs {
		fmt.Printf("\n%s (%d mutants)\n", r.Target, r.Mutants)
		fmt.Println("| class | mutants |")
		fmt.Println("|-------|---------|")
		for _, c := range classOrder {
			if n := r.Counts[c]; n > 0 {
				fmt.Printf("| %s | %d |\n", c, n)
			}
		}
	}
}
