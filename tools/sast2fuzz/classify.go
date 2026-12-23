package sast2fuzz

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// Annotation classes. Validated needs BOTH the beacon line covered and an
// attributed oracle failure; coverage alone never upgrades past reached-clean,
// and an oracle marker without coverage of the sink line is not counted.
const (
	Validated    = "validated"     // sink line covered and the alert's oracle fired
	ReachedClean = "reached-clean" // sink line covered, no oracle failure attributed
	NotReached   = "not-reached"   // sink line never executed (or not instrumented)
	OutOfScope   = "out-of-scope"  // no harness was emitted (skipped alert)
)

// ReadManifest parses MANIFEST.tsv as written by Plan.Manifest.
func ReadManifest(r io.Reader) (string, []ManifestRow, error) {
	var module string
	var rows []ManifestRow
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		if m, ok := strings.CutPrefix(line, "# sast2fuzz manifest v1 module="); ok {
			module = m
			continue
		}
		if line == "" || line == manifestHeader || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 10 {
			return "", nil, fmt.Errorf("manifest line %d: %d fields, want 10", n, len(f))
		}
		ln, err := strconv.Atoi(f[3])
		if err != nil {
			return "", nil, fmt.Errorf("manifest line %d: bad line number", n)
		}
		und := func(s string) string { return strings.TrimPrefix(s, "-") }
		rows = append(rows, ManifestRow{
			Alert: Alert{ID: f[0], Kind: und(f[1]), File: f[2], Line: ln, Rules: strings.Split(f[8], ",")},
			Entry: und(f[4]), Harness: und(f[5]), Fuzz: und(f[6]), CoverPkg: und(f[7]), Status: f[9],
		})
	}
	if module == "" && len(rows) > 0 {
		return "", nil, fmt.Errorf("manifest has no '# sast2fuzz manifest v1 module=' header")
	}
	return module, rows, sc.Err()
}

type block struct {
	l1, l2 int
	count  int64
}

// Coverage is a merged set of Go coverage profiles keyed by module-relative file.
type Coverage struct{ files map[string][]block }

// AddProfile merges one `go test -coverprofile` file (any mode). Paths are
// import-path based; module strips to the module-relative path.
func (c *Coverage) AddProfile(module string, r io.Reader) error {
	if c.files == nil {
		c.files = map[string][]block{}
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "mode:") {
			continue
		}
		// file.go:L1.C1,L2.C2 numStmt count
		file, tail, ok := strings.CutLast(line, ":")
		if !ok {
			return fmt.Errorf("coverage line %d: no file separator", n)
		}
		rest := strings.Fields(tail)
		var l1, c1, l2, c2 int
		var stmts int
		var count int64
		if len(rest) != 3 {
			return fmt.Errorf("coverage line %d: want 'L1.C1,L2.C2 stmts count'", n)
		}
		if _, err := fmt.Sscanf(rest[0], "%d.%d,%d.%d", &l1, &c1, &l2, &c2); err != nil {
			return fmt.Errorf("coverage line %d: %w", n, err)
		}
		var err error
		if stmts, err = strconv.Atoi(rest[1]); err != nil || stmts < 0 {
			return fmt.Errorf("coverage line %d: bad statement count", n)
		}
		if count, err = strconv.ParseInt(rest[2], 10, 64); err != nil {
			return fmt.Errorf("coverage line %d: bad hit count", n)
		}
		file = strings.TrimPrefix(file, module+"/")
		c.files[file] = append(c.files[file], block{l1, l2, count})
	}
	return sc.Err()
}

// Line reports whether file:line lies in an instrumented block and whether
// any such block executed. Granularity is the source line: a line shared by
// two blocks counts as hit when either ran.
func (c *Coverage) Line(file string, line int) (instrumented, hit bool) {
	for _, b := range c.files[file] {
		if b.l1 <= line && line <= b.l2 {
			instrumented = true
			hit = hit || b.count > 0
		}
	}
	return instrumented, hit
}

// FuzzLog holds what a `go test -fuzz` (or seed replay) log says.
type FuzzLog struct {
	oracle map[string]int  // alert id -> attributed oracle failures
	failed map[string]bool // Fuzz target names that failed
}

var (
	oracleRe = regexp.MustCompile(`sast2fuzz-oracle alert=([0-9a-f]{12})\b`)
	failRe   = regexp.MustCompile(`--- FAIL: (Fuzz\w+)`)
)

// AddLog merges one fuzz run log.
func (l *FuzzLog) AddLog(r io.Reader) error {
	if l.oracle == nil {
		l.oracle, l.failed = map[string]int{}, map[string]bool{}
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		for _, m := range oracleRe.FindAllStringSubmatch(line, -1) {
			l.oracle[m[1]]++
		}
		if m := failRe.FindStringSubmatch(line); m != nil {
			l.failed[m[1]] = true
		}
	}
	return sc.Err()
}

// Verdict is one alert's annotation.
type Verdict struct {
	Row      ManifestRow
	Class    string
	Evidence string
}

// Classify annotates every manifest row from coverage and fuzz-log evidence.
func Classify(rows []ManifestRow, cov *Coverage, lg *FuzzLog) []Verdict {
	if cov == nil {
		cov = &Coverage{}
	}
	if lg == nil {
		lg = &FuzzLog{}
	}
	out := make([]Verdict, 0, len(rows))
	for _, r := range rows {
		v := Verdict{Row: r}
		a := r.Alert
		if strings.HasPrefix(r.Status, "skipped") {
			v.Class, v.Evidence = OutOfScope, r.Status
			out = append(out, v)
			continue
		}
		instr, hit := cov.Line(a.File, a.Line)
		fired := lg.oracle[a.ID]
		var ev []string
		switch {
		case hit && fired > 0:
			v.Class = Validated
			ev = append(ev, fmt.Sprintf("beacon line covered; oracle fired %d time(s)", fired))
		case hit:
			v.Class = ReachedClean
			ev = append(ev, "beacon line covered; no attributed oracle failure")
		default:
			v.Class = NotReached
			if instr {
				ev = append(ev, "beacon line instrumented but never executed")
			} else {
				ev = append(ev, "beacon line not instrumented: re-run with -coverpkg="+r.CoverPkg)
			}
			if fired > 0 {
				ev = append(ev, "oracle marker present without coverage of the sink line: inconsistent evidence, not counted")
			}
		}
		if lg.failed[r.Fuzz] && fired == 0 {
			ev = append(ev, r.Fuzz+" failed without an oracle marker (fixture bug or another alert's oracle)")
		}
		v.Evidence = strings.Join(ev, "; ")
		out = append(out, v)
	}
	return out
}

// VerdictsTSV renders the annotation table.
func VerdictsTSV(vs []Verdict) []byte {
	var b bytes.Buffer
	b.WriteString("id\tkind\tsink\tfuzz\tclass\tevidence\n")
	for _, v := range vs {
		a := v.Row.Alert
		fmt.Fprintf(&b, "%s\t%s\t%s:%d\t%s\t%s\t%s\n", a.ID, dash(a.Kind), a.File, a.Line, dash(v.Row.Fuzz), v.Class, v.Evidence)
	}
	return b.Bytes()
}
