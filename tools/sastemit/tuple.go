// Package sastemit turns the sink inventory of tools/sinkinv into ranked
// tuples (Extract) and, per tuple, a draft fuzz test (Render). It is a lead
// generator: a draft is inert (build tag, f.Skip), is written only under a
// directory the go tool skips, and is never wired into targets. Design and
// limits: docs/fuzzing/sast-emit.md.
package sastemit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
)

// Template kinds. Every kind has one template in templates.go.
const (
	KindParser = "parser"
	KindAlloc  = "alloc"
	KindAuthz  = "authz"
	KindCrypto = "crypto"
	KindFormat = "format"
	KindSink   = "sink"
)

// Kinds lists the template kinds in a stable order.
var Kinds = []string{KindParser, KindAlloc, KindAuthz, KindCrypto, KindFormat, KindSink}

// Classes added by this package on top of the sinkinv classes.
const (
	ClassAllocMul  = "alloc-mul"
	ClassAuthzName = "authz-name"
	ClassCSV       = "csv"
)

// kindOf maps a sink class (sinkinv or local) to its template kind. A class
// that is absent has no template (reflect, unsafe).
var kindOf = map[string]string{
	"archive": KindParser, "xml": KindParser, "yaml": KindParser, "json-decode": KindParser, "url-parse": KindParser,
	"readall": KindAlloc, ClassAllocMul: KindAlloc,
	ClassAuthzName: KindAuthz,
	"crypto-prim":  KindCrypto, "crypto-compare": KindCrypto,
	"template": KindFormat, "redirect": KindFormat, ClassCSV: KindFormat,
	"path": KindSink, "exec": KindSink, "url-outbound": KindSink, "sql-built": KindSink,
}

// severity mirrors the class weights of tools/sinkinv (classify.go); the three
// local classes carry their own.
var severity = map[string]int{
	"exec": 9, "archive": 8, "template": 7, "sql-built": 8, "path": 6, "url-parse": 4, "url-outbound": 6,
	"redirect": 6, "xml": 6, "yaml": 6, "json-decode": 3, "crypto-compare": 7, "crypto-prim": 4, "readall": 6,
	ClassAllocMul: 5, ClassAuthzName: 8, ClassCSV: 4,
}

// Tuple is one candidate: a sink, where it is, and what is known about it.
type Tuple struct {
	ID       string
	Kind     string
	Class    string
	Func     string // "Name" or "(Type).Name", as sinkinv prints it
	File     string
	Line     int
	Reach    bool
	Harness  string // "no", "yes:name", "yes:replay"
	Gated    bool
	Severity int
	Score    int
	Detail   string
}

// TupleHeader is the first line of a tuples file.
const TupleHeader = "id\tkind\tclass\tfunc\tfile\tline\treach\tharness\tgated\tseverity\tscore\tdetail"

func yn(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// makeID is stable under line shifts: it hashes file, function, class and the
// ordinal of the sink among the same triple.
func makeID(file, fn, class string, ordinal int) string {
	h := sha256.Sum256([]byte(file + "\x00" + fn + "\x00" + class + "\x00" + strconv.Itoa(ordinal)))
	return "se" + hex.EncodeToString(h[:])[:8]
}

// scoreOf is severity times 3 when the sink is reachable from an entry package.
func scoreOf(sev int, reach bool) int {
	if reach {
		return sev * 3
	}
	return sev
}

// SortTuples orders by score descending, then file, line and class.
func SortTuples(ts []Tuple) {
	sort.SliceStable(ts, func(i, j int) bool {
		a, b := ts[i], ts[j]
		switch {
		case a.Score != b.Score:
			return a.Score > b.Score
		case a.File != b.File:
			return a.File < b.File
		case a.Line != b.Line:
			return a.Line < b.Line
		}
		return a.Class < b.Class
	})
}

// WriteTSV writes the header and one row per tuple.
func WriteTSV(w io.Writer, ts []Tuple) error {
	bw := bufio.NewWriter(w)
	_, _ = fmt.Fprintln(bw, TupleHeader) // a write error to bw is sticky and returned by Flush
	for _, t := range ts {
		_, _ = fmt.Fprintf(bw, "%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\t%d\t%d\t%s\n", t.ID, t.Kind, t.Class, t.Func, t.File, t.Line,
			yn(t.Reach), t.Harness, yn(t.Gated), t.Severity, t.Score, clean(t.Detail))
	}
	return bw.Flush()
}

func clean(s string) string { return strings.NewReplacer("\t", " ", "\n", " ").Replace(s) }

// ReadTSV parses a tuples file written by WriteTSV.
func ReadTSV(path string) ([]Tuple, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- operator-named input file (CLI flag)
	if err != nil {
		return nil, err
	}
	var out []Tuple
	for i, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		if i == 0 {
			if l != TupleHeader {
				return nil, fmt.Errorf("%s: unexpected header %q", path, l)
			}
			continue
		}
		f := strings.SplitN(l, "\t", 12)
		if len(f) != 12 {
			return nil, fmt.Errorf("%s:%d: %d columns, want 12", path, i+1, len(f))
		}
		line, e1 := strconv.Atoi(f[5])
		sev, e2 := strconv.Atoi(f[9])
		score, e3 := strconv.Atoi(f[10])
		if e1 != nil || e2 != nil || e3 != nil {
			return nil, fmt.Errorf("%s:%d: bad number", path, i+1)
		}
		out = append(out, Tuple{ID: f[0], Kind: f[1], Class: f[2], Func: f[3], File: f[4], Line: line, Reach: f[6] == "yes",
			Harness: f[7], Gated: f[8] == "yes", Severity: sev, Score: score, Detail: f[11]})
	}
	return out, nil
}

// ScanRow is one row of `sinkinv scan` output.
type ScanRow struct {
	File   string
	Line   int
	Func   string
	Class  string
	Reach  bool
	Detail string
}

// ReadScan parses the output of `sinkinv scan`.
func ReadScan(path string) ([]ScanRow, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- operator-named input file (CLI flag)
	if err != nil {
		return nil, err
	}
	var out []ScanRow
	for i, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		if i == 0 {
			if l != "file\tline\tfunc\tclass\treach\tdetail" {
				return nil, fmt.Errorf("%s: not sinkinv scan output (header %q)", path, l)
			}
			continue
		}
		f := strings.SplitN(l, "\t", 6)
		if len(f) != 6 {
			return nil, fmt.Errorf("%s:%d: %d columns, want 6", path, i+1, len(f))
		}
		line, err := strconv.Atoi(f[1])
		if err != nil {
			return nil, fmt.Errorf("%s:%d: bad line", path, i+1)
		}
		out = append(out, ScanRow{File: f[0], Line: line, Func: f[2], Class: f[3], Reach: f[4] == "y" || f[4] == "yes", Detail: f[5]})
	}
	return out, nil
}

// ReadGap returns the set of file|func|class keys listed by the coverage-gap
// table (sast-coverage-gap.tsv): the sinks no fuzz replay ran.
func ReadGap(path string) (map[string]bool, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- operator-named input file (CLI flag)
	if err != nil {
		return nil, err
	}
	set := map[string]bool{}
	for i, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		if i == 0 {
			continue
		}
		f := strings.Split(l, "\t")
		if len(f) < 12 {
			return nil, fmt.Errorf("%s:%d: %d columns, want 12", path, i+1, len(f))
		}
		if f[2] == "fuzz-replay" {
			continue
		}
		set[gapKey(f[3], f[5], f[6])] = true
	}
	return set, nil
}

func gapKey(file, fn, class string) string { return file + "|" + fn + "|" + class }
