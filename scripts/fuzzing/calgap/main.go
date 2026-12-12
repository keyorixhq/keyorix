// Command calgap reports the calibration gap of every resguard-budgeted fuzz
// target: the basic blocks the accumulated fuzz corpus reaches and the calibration
// corpus does not, grouped by function, with the cold single-input allocation of
// the first input that reached each group, plus the hostile seed classes the
// calibration corpus lacks. See internal/fuzzutil/resguard/README.md ("Calibration
// gap") for what it does NOT verify.
//
// REPORT-ONLY: the exit status is 0 whatever is found unless -enforce is given.
// Flipping CI to -enforce is a human decision (documented in the README), never a
// date check in code.
//
// Usage (repository root):
//
//	go run ./scripts/fuzzing/calgap [-only REGEXP] [-corpus DIR] [-out DIR] [-enforce]
//
// -corpus DIR: a directory of go-fuzz-format files (the accumulated fuzz corpus that
// lives outside the repository, e.g. a fuzz cache). They are copied into the
// package's testdata/fuzz/<Func>/ for the run and removed afterwards. Without it
// only the f.Add seeds and the committed testdata/fuzz seeds count as the fuzz corpus.
package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

//go:embed targets.tsv
var targetsTSV string

type target struct {
	ID, Pkg, CoverPkg, CalibRun, FuzzFunc, ClassRun, VerifyRun string
}

func parseTargets(s string) []target {
	var out []target
	for l := range strings.SplitSeq(s, "\n") {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Split(l, "\t")
		if len(f) < 6 || len(f) > 7 {
			continue
		}
		t := target{ID: f[0], Pkg: f[1], CoverPkg: f[2], CalibRun: f[3], FuzzFunc: f[4], ClassRun: f[5]}
		if len(f) == 7 {
			t.VerifyRun = f[6]
		}
		out = append(out, t)
	}
	return out
}

var reSeed = regexp.MustCompile(`^=== RUN\s+(\S+)/(\S+)$`)

func main() {
	root := flag.String("root", ".", "repository root")
	out := flag.String("out", ".scratch/calgap", "output directory")
	only := flag.String("only", "", "regexp on target id")
	corpus := flag.String("corpus", "", "directory of go-fuzz corpus files outside the repo (copied in for the run)")
	maxAttr := flag.Int("max-attrib", 300, "cold single-input runs spent attributing gap groups per target")
	enforce := flag.Bool("enforce", false, "exit 1 when a gap or missing hostile class is found (default: report-only)")
	flag.Parse()

	absRoot, err := filepath.Abs(*root)
	check(err)
	*out, err = filepath.Abs(*out)
	check(err)
	check(os.MkdirAll(*out, 0o750))
	var filter *regexp.Regexp
	if *only != "" {
		filter = regexp.MustCompile(*only)
	}
	var rep bytes.Buffer
	problems := 0
	built := map[string]string{}
	for _, tg := range parseTargets(targetsTSV) {
		if filter != nil && !filter.MatchString(tg.ID) {
			continue
		}
		start := time.Now()
		n, err := runTarget(absRoot, *out, *corpus, *maxAttr, tg, built, &rep)
		if err != nil {
			fmt.Fprintf(&rep, "## %s\nERROR: %v\n\n", tg.ID, err)
			problems++
		}
		problems += n
		logf("%s done in %s", tg.ID, time.Since(start).Round(time.Second))
	}
	for _, b := range built {
		_ = os.Remove(b)
	}
	check(os.WriteFile(filepath.Join(*out, "calgap-report.md"), rep.Bytes(), 0o600))
	_, _ = os.Stdout.Write(rep.Bytes())
	if *enforce && problems > 0 {
		os.Exit(1)
	}
}

func runTarget(root, out, corpusDir string, maxAttr int, tg target, built map[string]string, rep *bytes.Buffer) (int, error) {
	dir := filepath.Join(root, tg.Pkg)
	cover := []string{"./" + tg.Pkg}
	if tg.CoverPkg != "" {
		cover = append(cover, strings.Split(tg.CoverPkg, ",")...)
	}
	bin, ok := built[tg.Pkg]
	if !ok {
		bin = filepath.Join(os.TempDir(), "calgap-"+strings.ReplaceAll(tg.Pkg, "/", "_")+".test")
		args := []string{"test", "-c", "-cover", "-covermode=set", "-coverpkg=" + strings.Join(cover, ","), "-o", bin, "./" + tg.Pkg}
		if o, err := goCmd(root, args...); err != nil {
			return 0, fmt.Errorf("build: %v\n%s", err, tail(o, 800))
		}
		built[tg.Pkg] = bin
	}
	dirs, err := pkgDirs(root, cover)
	if err != nil {
		return 0, err
	}
	fm := &SourceFuncs{Open: func(file string) ([]byte, error) {
		d, ok := dirs[path.Dir(file)]
		if !ok {
			return nil, fmt.Errorf("no dir for %s", file)
		}
		return os.ReadFile(filepath.Join(d, path.Base(file))) // #nosec G304 -- a source file of a package this tool just listed
	}}

	if corpusDir != "" {
		cleanup, err := stageCorpus(dir, tg.FuzzFunc, corpusDir)
		if err != nil {
			return 0, err
		}
		defer cleanup()
	}

	calibProf := filepath.Join(out, tg.ID+".calib.cover")
	fuzzProf := filepath.Join(out, tg.ID+".fuzz.cover")
	if o, _ := runBin(bin, dir, nil, "-test.run", tg.CalibRun, "-test.v", "-test.count=1", "-test.coverprofile="+calibProf); !bytes.Contains(o, []byte("--- PASS")) {
		return 0, fmt.Errorf("calibration entry %q did not pass or matched nothing:\n%s", tg.CalibRun, tail(string(o), 800))
	}
	fuzzOut, _ := runBin(bin, dir, nil, "-test.run", "^"+tg.FuzzFunc+"$", "-test.v", "-test.count=1", "-test.coverprofile="+fuzzProf)
	var inputs []string
	for l := range strings.SplitSeq(string(fuzzOut), "\n") {
		if m := reSeed.FindStringSubmatch(strings.TrimSpace(l)); m != nil && m[1] == tg.FuzzFunc {
			inputs = append(inputs, m[2])
		}
	}
	if len(inputs) == 0 {
		return 0, fmt.Errorf("fuzz function %s ran no seed subtests", tg.FuzzFunc)
	}
	cp, err := readProfile(calibProf)
	if err != nil {
		return 0, err
	}
	fp, err := readProfile(fuzzProf)
	if err != nil {
		return 0, err
	}
	groups := Gap(cp, fp, fm)
	// A group the calibration corpus misses may still be measured against the finished
	// budget by a separate verification entry (the claimed-size seeds): mark it, never hide it.
	if tg.VerifyRun != "" {
		vProf := filepath.Join(out, tg.ID+".verify.cover")
		if o, _ := runBin(bin, dir, nil, "-test.run", tg.VerifyRun, "-test.v", "-test.count=1", "-test.coverprofile="+vProf); bytes.Contains(o, []byte("--- PASS")) {
			if vp, err := readProfile(vProf); err == nil {
				for i := range groups {
					groups[i].Verified = true
					for _, b := range groups[i].Blocks {
						if !vp.Covered[b] {
							groups[i].Verified = false
							break
						}
					}
				}
			}
		}
	}

	if len(inputs) > maxAttr {
		inputs = inputs[:maxAttr]
	}
	Attribute(groups, inputs, func(in string) (map[string]bool, int64) {
		prof := filepath.Join(out, "attrib.tmp.cover")
		o, _ := runBin(bin, dir, []string{"RESGUARD_COSTLOG=1", "RESGUARD_SAMPLE_EVERY=1"},
			"-test.run", "^"+tg.FuzzFunc+"$/^"+regexp.QuoteMeta(in)+"$", "-test.v", "-test.count=1", "-test.coverprofile="+prof)
		p, err := readProfile(prof)
		if err != nil {
			return nil, -1
		}
		return p.Covered, maxAlloc(o)
	})

	fmt.Fprintf(rep, "## %s (%s, fuzz func %s)\n\n", tg.ID, tg.Pkg, tg.FuzzFunc)
	fmt.Fprintf(rep, "calibration blocks covered: %d; fuzz-corpus blocks covered: %d (%d fuzz inputs); gap groups: %d\n\n",
		len(cp.Covered), len(fp.Covered), len(inputs), len(groups))
	for _, g := range groups {
		a := "not measured"
		if g.Alloc >= 0 {
			a = fmt.Sprintf("%d B (cold, one input)", g.Alloc)
		}
		first := g.First
		if first == "" {
			first = "(not attributed within -max-attrib)"
		}
		v := ""
		if g.Verified {
			v = "; every block is reached by the verification entry (" + tg.VerifyRun + ") that checks it against the committed ceiling"
		}
		fmt.Fprintf(rep, "- calibration gap: %s: %d blocks, %d stmts; first input %s; alloc %s%s\n", g.Func, len(g.Blocks), g.Stmts, first, a, v)
	}

	problems := 0
	for _, g := range groups {
		if !g.Verified {
			problems++
		}
	}
	o, _ := runBin(bin, dir, nil, "-test.run", tg.ClassRun, "-test.v", "-test.count=1")
	classes := 0
	for l := range strings.SplitSeq(string(o), "\n") {
		if _, after, ok := strings.Cut(l, "CALGAP-CLASS-VERIFIED "); ok {
			fmt.Fprintf(rep, "- hostile class verified-only (calibration lacks it; checked against the ceiling): %s\n", strings.TrimSpace(after))
		} else if _, after, ok := strings.Cut(l, "CALGAP-CLASS "); ok {
			fmt.Fprintf(rep, "- hostile class missing: %s\n", strings.TrimSpace(after))
			classes++
		}
	}
	if !bytes.Contains(o, []byte("--- PASS")) {
		fmt.Fprintf(rep, "- hostile classes: NOT CHECKED (test %q did not run or pass)\n", tg.ClassRun)
		problems++
	}
	fmt.Fprintf(rep, "\n")
	return problems + classes, nil
}

func stageCorpus(pkgDir, fn, src string) (func(), error) {
	dst := filepath.Join(pkgDir, "testdata", "fuzz", fn)
	if err := os.MkdirAll(dst, 0o750); err != nil {
		return nil, err
	}
	var staged []string
	cleanup := func() {
		for _, s := range staged {
			_ = os.Remove(s)
		}
	}
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, e := os.ReadFile(p) // #nosec G304 G122 -- operator-supplied corpus directory
		if e != nil {
			return e
		}
		name := filepath.Join(dst, "calgap-"+d.Name())
		staged = append(staged, name)
		return os.WriteFile(name, b, 0o600) // #nosec G703 -- d.Name() is a base name joined under the harness's own testdata dir
	})
	if err != nil {
		cleanup()
		return nil, err
	}
	return cleanup, nil
}

var reAlloc = regexp.MustCompile(`^RESGUARDCOST (.*)$`)

// maxAlloc returns the largest alloc_bytes of any RESGUARDCOST line, -1 if none.
func maxAlloc(out []byte) int64 {
	best := int64(-1)
	for l := range strings.SplitSeq(string(out), "\n") {
		m := reAlloc.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		var rec struct {
			Meters map[string]struct {
				V float64 `json:"v"`
			} `json:"meters"`
		}
		if json.Unmarshal([]byte(m[1]), &rec) == nil {
			if a, ok := rec.Meters["alloc_bytes"]; ok && int64(a.V) > best {
				best = int64(a.V)
			}
		}
	}
	return best
}

func readProfile(p string) (Profile, error) {
	f, err := os.Open(p) // #nosec G304 -- a profile this tool just asked go test to write
	if err != nil {
		return Profile{}, err
	}
	defer func() { _ = f.Close() }()
	return ParseProfile(f)
}

func pkgDirs(root string, pats []string) (map[string]string, error) {
	o, err := goCmd(root, append([]string{"list", "-f", "{{.ImportPath}}\t{{.Dir}}"}, pats...)...)
	if err != nil {
		return nil, fmt.Errorf("go list: %v\n%s", err, tail(o, 500))
	}
	m := map[string]string{}
	for l := range strings.SplitSeq(o, "\n") {
		if f := strings.Split(l, "\t"); len(f) == 2 {
			m[f[0]] = f[1]
		}
	}
	return m, nil
}

func goCmd(root string, args ...string) (string, error) {
	cmd := exec.Command("go", args...) // #nosec G204 -- fixed subcommands, targets from an embedded table
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOFLAGS=")
	o, err := cmd.CombinedOutput()
	return string(o), err
}

func runBin(bin, dir string, env []string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...) // #nosec G204 -- the test binary this tool just built // nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- bin is the test binary this hand-run tool just built; no remote input reaches it
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err := cmd.Run()
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		logf("cannot run %s: %v", filepath.Base(bin), err)
	}
	return buf.Bytes(), err
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return "..." + s[len(s)-n:]
}

func logf(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "%s calgap: %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(f, a...))
}

func check(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "calgap: %v\n", err)
		os.Exit(1)
	}
}
