// Command resguardmeasure measures every resguard budget of the repository in two
// process states, cold and warm, and reports each meter's cost against the ceiling
// its budget applies.
//
// Why a command and not a test: a cold measurement needs a FRESH PROCESS per seed, and
// the harnesses live in ~25 packages. The command compiles each package's test binary
// once (go test -c), then runs that binary as many times as needed.
//
//	cold  one process per seed, that seed alone (-test.run '^FuzzX$/^seed$'): what a fuzz
//	      worker sees for the first input it is given, and what the rig's replay hides.
//	warm  one process per fuzz function, the whole seed set run -warm-count times; the
//	      LAST pass is the warm cost (pools, caches and lazy init already paid by the
//	      other seeds and by the seed's own earlier pass).
//
// Costs come from the RESGUARDCOST lines that resguard.Budget.Check prints when
// RESGUARD_COSTLOG=1 (internal/fuzzutil/resguard/costlog.go); RESGUARD_SAMPLE_EVERY=1
// makes every seed's alloc meters exact, not 1-in-N. A seed's cost is the maximum over
// the Check calls it made. What this does NOT measure: the harness's own allocation (the
// probe counts the whole process between its two reads and cannot separate a server
// goroutine from the code under test), and any input that is not a committed seed.
//
// Usage (from the repository root):
//
//	go run ./scripts/fuzzing/resguardmeasure [-only REGEXP] [-out DIR] [-warm-count N]
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// resguard is test-only (INV-RES-test-only: TestResguardImportedOnlyFromTests), so this
// command cannot import it. The wire contract is mirrored here and pinned to the real
// types by TestWireMatchesResguard in main_test.go.
const (
	costLogPrefix  = "RESGUARDCOST "
	costLogEnv     = "RESGUARD_COSTLOG"
	sampleEveryEnv = "RESGUARD_SAMPLE_EVERY"
)

type meterCost struct {
	Value    float64 `json:"v"`
	Ceiling  float64 `json:"ceil"`
	Absolute bool    `json:"abs,omitempty"`
	Advisory bool    `json:"advisory,omitempty"`
}

type costRecord struct {
	Target       string               `json:"target"`
	InputLen     int                  `json:"input_len"`
	Sampled      bool                 `json:"sampled"`
	AllocSampled bool                 `json:"alloc_sampled"`
	WindowShared bool                 `json:"window_shared,omitempty"`
	Meters       map[string]meterCost `json:"meters"`
}

const (
	flagColdOverCeiling = 0.70 // cold cost above this share of the ceiling is flagged
	flagColdOverWarm    = 1.5  // cold/warm above this is flagged
	// ratioNoiseFloor: a cold/warm ratio is only flagged when the cold cost is at least
	// this share of the ceiling; below it the ratio of two tiny numbers is noise.
	ratioNoiseFloor = 0.05
)

type budgetFile struct {
	Path   string
	Pkg    string // directory of the package, relative to the root
	Target string
	Seeds  int
	Meters map[string]struct {
		AbsMax float64 `json:"abs_max"`
		Mode   string  `json:"mode"`
	}
}

// sample is one RESGUARDCOST line attributed to the test that printed it.
type sample struct {
	Test string // FuzzX/seed#0
	Pass int    // 1-based: how many times this test had started when the line was printed
	costRecord
}

// parsed is the structured form of one test-binary run.
type parsed struct {
	Samples []sample
	Status  map[string]string // "Test#pass" -> PASS|FAIL|SKIP
	Failure map[string]string // "Test#pass" -> first RESGUARD/failure line
	Seeds   []string          // subtests seen in pass 1, in order
}

var (
	reRun    = regexp.MustCompile(`^=== (?:RUN|NAME)\s+(\S+)`)
	reResult = regexp.MustCompile(`^\s*--- (PASS|FAIL|SKIP): (\S+)`)
)

// parse reads `go test -v` output (stdout and stderr interleaved on one pipe).
func parse(out []byte) parsed {
	p := parsed{Status: map[string]string{}, Failure: map[string]string{}}
	started := map[string]int{}
	finished := map[string]int{}
	seenSeed := map[string]bool{}
	cur := ""
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		line := sc.Text()
		if m := reRun.FindStringSubmatch(line); m != nil {
			cur = m[1]
			if strings.HasPrefix(line, "=== RUN") {
				started[cur]++
				if started[cur] == 1 && strings.Count(cur, "/") == 1 && !seenSeed[cur] {
					seenSeed[cur] = true
					p.Seeds = append(p.Seeds, cur)
				}
			}
			continue
		}
		if m := reResult.FindStringSubmatch(line); m != nil {
			finished[m[2]]++
			p.Status[fmt.Sprintf("%s#%d", m[2], finished[m[2]])] = m[1]
			continue
		}
		if rest, ok := strings.CutPrefix(line, costLogPrefix); ok {
			var rec costRecord
			if err := json.Unmarshal([]byte(rest), &rec); err != nil {
				continue
			}
			p.Samples = append(p.Samples, sample{Test: cur, Pass: max(started[cur], 1), costRecord: rec})
			continue
		}
		if cur != "" && strings.Contains(line, "RESGUARD ") {
			key := fmt.Sprintf("%s#%d", cur, max(started[cur], 1))
			if _, ok := p.Failure[key]; !ok {
				p.Failure[key] = strings.TrimSpace(line)
			}
		}
	}
	return p
}

// cell is one meter of one seed in one state.
type cell struct {
	V, Ceil  float64
	Abs      bool
	Advisory bool
	ok       bool
}

// seedKey identifies a measured seed.
type seedKey struct{ Pkg, Func, Seed, Target string }

type state struct {
	Meters map[string]cell // max over the seed's Check calls
	Status string
	Fail   string
}

type result struct {
	Cold, Warm map[seedKey]*state
	Replay     map[string][]string // package/func -> seeds
	Targets    map[string]*budgetFile
}

func fold(dst map[seedKey]*state, k seedKey, s sample, status, fail string) {
	st := dst[k]
	if st == nil {
		st = &state{Meters: map[string]cell{}}
		dst[k] = st
	}
	if status != "" {
		st.Status = status
	}
	if fail != "" {
		st.Fail = fail
	}
	for name, mc := range s.Meters {
		c := st.Meters[name]
		if !c.ok || mc.Value > c.V {
			st.Meters[name] = cell{V: mc.Value, Ceil: mc.Ceiling, Abs: mc.Absolute, Advisory: mc.Advisory, ok: true}
		}
	}
}

func main() {
	root := flag.String("root", ".", "repository root")
	out := flag.String("out", ".scratch/resguardmeasure", "output directory (raw logs and results.tsv)")
	only := flag.String("only", "", "regexp: measure only packages whose path or budget target matches")
	warmCount := flag.Int("warm-count", 2, "passes of the whole seed set in the warm process; the last one is the warm cost")
	timeout := flag.Duration("timeout", 5*time.Minute, "per-process test timeout")
	binDir := flag.String("bin-dir", os.TempDir(), "where compiled test binaries go")
	flag.Parse()
	start := time.Now()

	absRoot, err := filepath.Abs(*root)
	check(err)
	check(os.MkdirAll(*out, 0o750))
	var filter *regexp.Regexp
	if *only != "" {
		filter = regexp.MustCompile(*only)
	}

	budgets, err := discover(absRoot)
	check(err)
	byPkg := map[string][]*budgetFile{}
	var pkgs []string
	for _, b := range budgets {
		if filter != nil && !filter.MatchString(b.Pkg) && !filter.MatchString(b.Target) {
			continue
		}
		if _, ok := byPkg[b.Pkg]; !ok {
			pkgs = append(pkgs, b.Pkg)
		}
		byPkg[b.Pkg] = append(byPkg[b.Pkg], b)
	}
	sort.Strings(pkgs)
	logf("%d budget files in %d packages (root %s)", len(budgets), len(pkgs), absRoot)

	res := &result{Cold: map[seedKey]*state{}, Warm: map[seedKey]*state{}, Replay: map[string][]string{}, Targets: map[string]*budgetFile{}}
	for _, b := range budgets {
		res.Targets[b.Target] = b
	}
	raw, err := os.Create(filepath.Join(*out, "raw.jsonl"))
	check(err)
	defer func() { _ = raw.Close() }()

	for i, pkg := range pkgs {
		logf("[%d/%d] %s: building test binary", i+1, len(pkgs), pkg)
		bin := filepath.Join(*binDir, "resguardmeasure-"+strings.ReplaceAll(pkg, "/", "_")+".test")
		if msg, err := build(absRoot, pkg, bin); err != nil {
			logf("[%d/%d] %s: BUILD FAILED, skipped: %v\n%s", i+1, len(pkgs), pkg, err, tail(msg, 1500))
			continue
		}
		dir := filepath.Join(absRoot, pkg)
		funcs := listFuzz(bin, dir)
		logf("[%d/%d] %s: %d fuzz functions", i+1, len(pkgs), pkg, len(funcs))
		for _, fn := range funcs {
			measureFunc(res, raw, *out, bin, dir, pkg, fn, *warmCount, *timeout)
		}
		_ = os.Remove(bin)
	}

	writeResults(*out, res)
	logf("done in %s; results in %s", time.Since(start).Round(time.Second), *out)
}

func measureFunc(res *result, raw *os.File, out, bin, dir, pkg, fn string, warmCount int, timeout time.Duration) {
	env := []string{costLogEnv + "=1", sampleEveryEnv + "=1"}
	runArgs := func(pattern string, count int) []string {
		return []string{"-test.run", pattern, "-test.v", fmt.Sprintf("-test.count=%d", count), "-test.timeout", timeout.String()}
	}
	warmOut, _ := runBin(bin, dir, env, runArgs("^"+fn+"$", warmCount))
	_ = os.WriteFile(filepath.Join(out, "warm-"+strings.ReplaceAll(pkg, "/", "_")+"-"+fn+".log"), warmOut, 0o600)
	w := parse(warmOut)
	if len(w.Seeds) == 0 {
		logf("  %s: no seed subtests, skipped", fn)
		return
	}
	res.Replay[pkg+"/"+fn] = w.Seeds
	measured := 0
	for _, s := range w.Samples {
		writeRaw(raw, "warm", pkg, fn, s)
		if s.Pass != warmCount || !strings.HasPrefix(s.Test, fn+"/") {
			continue
		}
		k := seedKey{pkg, fn, strings.TrimPrefix(s.Test, fn+"/"), s.Target}
		key := fmt.Sprintf("%s#%d", s.Test, s.Pass)
		fold(res.Warm, k, s, w.Status[key], w.Failure[key])
	}
	for _, seed := range w.Seeds {
		name := strings.TrimPrefix(seed, fn+"/")
		coldOut, _ := runBin(bin, dir, env, runArgs("^"+fn+"$/^"+regexp.QuoteMeta(name)+"$", 1))
		c := parse(coldOut)
		if len(c.Samples) == 0 {
			_ = os.WriteFile(filepath.Join(out, "cold-nosample-"+strings.ReplaceAll(pkg, "/", "_")+"-"+fn+"-"+sanitize(name)+".log"), coldOut, 0o600)
		}
		for _, s := range c.Samples {
			writeRaw(raw, "cold", pkg, fn, s)
			k := seedKey{pkg, fn, name, s.Target}
			key := fmt.Sprintf("%s#%d", s.Test, s.Pass)
			fold(res.Cold, k, s, c.Status[key], c.Failure[key])
			measured++
		}
		if fail := c.Failure[seed+"#1"]; fail != "" {
			logf("  %s %s: FAILS COLD: %s", fn, name, tail(fail, 300))
		}
	}
	logf("  %s: %d seeds, %d cold samples", fn, len(w.Seeds), measured)
}

func writeRaw(raw *os.File, kind, pkg, fn string, s sample) {
	line, _ := json.Marshal(struct {
		Kind, Pkg, Func string
		sample
	}{kind, pkg, fn, s})
	_, _ = raw.Write(append(line, '\n'))
}

func sanitize(s string) string {
	return regexp.MustCompile(`[^A-Za-z0-9._-]+`).ReplaceAllString(s, "_")
}

func discover(root string) ([]*budgetFile, error) {
	var out []*budgetFile
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", ".scratch", "tmp":
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Base(filepath.Dir(path)) != "testdata" || !strings.HasPrefix(d.Name(), "resguard") || !strings.HasSuffix(d.Name(), ".json") {
			return nil
		}
		data, err := os.ReadFile(path) // #nosec G304 G122 -- walking the repository's own testdata with a hand-run dev tool; nothing races it
		if err != nil {
			return err
		}
		b := &budgetFile{}
		if err := json.Unmarshal(data, b); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		rel, _ := filepath.Rel(root, path)
		b.Path = rel
		b.Pkg = filepath.Dir(filepath.Dir(rel))
		out = append(out, b)
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, err
}

func build(root, pkg, bin string) (string, error) {
	cmd := exec.Command("go", "test", "-c", "-o", bin, "./"+pkg) // #nosec G204 -- pkg comes from a directory walk of this repository
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOFLAGS=") // the machine-wide GOFLAGS may carry -trimpath
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func listFuzz(bin, dir string) []string {
	out, _ := runBin(bin, dir, nil, []string{"-test.list", "^Fuzz"})
	var fns []string
	for l := range strings.FieldsSeq(string(out)) {
		if strings.HasPrefix(l, "Fuzz") {
			fns = append(fns, l)
		}
	}
	return fns
}

// runBin runs the compiled test binary in the package directory (tests read testdata
// relative to it). stdout and stderr share one pipe so the RUN lines and the
// RESGUARDCOST lines keep their order.
func runBin(bin, dir string, env, args []string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...) // #nosec G204 -- a binary this command just compiled // nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- bin is the test binary this hand-run measurement tool just built; no remote input reaches it
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err := cmd.Run()
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		logf("  cannot run %s: %v", filepath.Base(bin), err)
	}
	return buf.Bytes(), err
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return "..." + s[len(s)-n:]
}

func logf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "%s resguardmeasure: %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
}

func check(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "resguardmeasure: %v\n", err)
		os.Exit(1)
	}
}
