package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
)

type block struct{ s, e, n int }

// Profile holds Go text-format coverage blocks per repo-relative file.
type Profile map[string][]block

// ReadProfiles merges text profiles (counts add up across files).
func ReadProfiles(paths []string, module string) (Profile, error) {
	p := Profile{}
	for _, path := range paths {
		if path == "" {
			continue
		}
		f, err := os.Open(path) // #nosec G304 -- operator-named coverage profile (CLI flag)
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			line := sc.Text()
			i := strings.LastIndex(line, ":")
			if strings.HasPrefix(line, "mode:") || i < 0 {
				continue
			}
			var sl, sc2, el, ec, stmts, n int
			if _, err := fmt.Sscanf(line[i+1:], "%d.%d,%d.%d %d %d", &sl, &sc2, &el, &ec, &stmts, &n); err != nil {
				continue
			}
			file := strings.TrimPrefix(line[:i], module+"/")
			p[file] = append(p[file], block{sl, el, n})
		}
		_ = f.Close()
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// At reports whether any block covers the line and whether one of them ran.
func (p Profile) At(file string, line int) (instrumented, covered bool) {
	for _, b := range p[file] {
		if b.s <= line && line <= b.e {
			instrumented = true
			if b.n > 0 {
				return true, true
			}
		}
	}
	return
}

// Inputs for Join. A nil DAST profile means the DAST column is not emitted.
type Inputs struct {
	Fuzz, Unit, DAST Profile
	Recent           map[string]bool // files changed in the recent window
	ADRDirs          map[string]bool // package dirs named by an ADR conformance row
}

type Out struct {
	Row
	State, Product    string
	Recent, ADR, Dast bool
	Score, Rank       int
	HasDAST           bool
}

// nonProduct lists directory prefixes as components, not as "a/b/" literals:
// scripts/ci/select-affected.py reads a multi-component literal in non-test
// code as a reference to that directory and would select this package as a
// code seed whenever a test file under internal/testutil changes.
var nonProduct = []string{"scripts", "tools", "fuzz", "fuzzkit", "devtools", path.Join("internal", "fuzzutil"), path.Join("internal", "testutil"), "examples"}

func product(file string) bool {
	for _, p := range nonProduct {
		if strings.HasPrefix(file, p+"/") {
			return false
		}
	}
	b := strings.ToLower(file)
	return !strings.Contains(b, "test") && !strings.Contains(b, "fake") && !strings.Contains(b, "mock")
}

func dirOf(file string) string {
	return path.Dir(file)
}

// Join classifies every row (fuzz-replay > unit-only > network-only > neither),
// scores the ones fuzz replay never ran, and numbers them best first.
func Join(rows []Row, in Inputs) []Out {
	out := make([]Out, 0, len(rows))
	for _, r := range rows {
		o := Out{Row: r, Product: "n", HasDAST: in.DAST != nil}
		if product(r.File) {
			o.Product = "y"
		}
		_, fz := in.Fuzz.At(r.File, r.Line)
		_, un := in.Unit.At(r.File, r.Line)
		_, o.Dast = in.DAST.At(r.File, r.Line)
		o.Recent, o.ADR = in.Recent[r.File], in.ADRDirs[dirOf(r.File)]
		switch {
		case fz:
			o.State = "fuzz-replay"
		case un:
			o.State = "unit-only"
		case o.Dast:
			o.State = "reached-over-the-network"
		default:
			o.State = "neither"
		}
		if !fz && o.Product == "y" {
			o.Score = weights[r.Class]
			o.Score += boolInt(r.Reach)*3 + boolInt(o.Recent)*2 + boolInt(!o.ADR)*2 + boolInt(o.State == "neither")
			if o.Dast {
				o.Score += 20 // reachable from the network, no fuzz replay: first
			}
		}
		out = append(out, o)
	}
	order := make([]int, 0, len(out))
	for i := range out {
		if out[i].Score > 0 {
			order = append(order, i)
		}
	}
	sort.SliceStable(order, func(a, b int) bool { return out[order[a]].Score > out[order[b]].Score })
	for r, i := range order {
		out[i].Rank = r + 1
	}
	return out
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// say writes formatted text; a failed write surfaces at the writer's Flush.
func say(w io.Writer, format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) }

func yn(b bool) string {
	if b {
		return "y"
	}
	return "n"
}

// WriteTSV writes all rows: ranked ones first (by rank), then the rest in scan order.
func WriteTSV(w *bufio.Writer, rows []Out) {
	hdr := "rank\tscore\tstate\tfile\tline\tfunc\tclass\tproduct\treachable\trecent\tadr_row\tdetail"
	if len(rows) > 0 && rows[0].HasDAST {
		hdr = strings.Replace(hdr, "state\t", "state\tdast_reached\t", 1)
	}
	say(w, "%s\n", hdr)
	sorted := append([]Out(nil), rows...)
	sort.SliceStable(sorted, func(i, j int) bool {
		a, b := sorted[i].Rank, sorted[j].Rank
		if (a == 0) != (b == 0) {
			return b == 0
		}
		return a != 0 && a < b
	})
	for _, o := range sorted {
		rank := ""
		if o.Rank > 0 {
			rank = strconv.Itoa(o.Rank)
		}
		cols := []string{rank, strconv.Itoa(o.Score), o.State}
		if o.HasDAST {
			cols = append(cols, yn(o.Dast))
		}
		cols = append(cols, o.File, strconv.Itoa(o.Line), o.Func, o.Class, o.Product, yn(o.Reach), yn(o.Recent), yn(o.ADR), o.Detail)
		say(w, "%s\n", strings.Join(cols, "\t"))
	}
}

// hints say what a harness would need to drive a class of sink.
var hints = map[string]string{
	"exec":           "a fake runner or PATH stub plus hostile argument and environment strings; oracle: argv equals the intended vector",
	"archive":        "an archive/stream generator with oversized, nested and path-escaping entries; oracle: bounded memory, no write outside the target dir",
	"template":       "template text and data from the input side; oracle: no unintended field or method access, bounded output",
	"sql-built":      "hostile identifiers and values into the builder; oracle: statement shape unchanged (parameters only)",
	"path":           "hostile relative paths, dot segments and links in a temp dir; oracle: result stays under the root",
	"url-parse":      "URL strings with odd schemes, hosts and userinfo; oracle: accepted set equals the policy",
	"url-outbound":   "a loopback target with redirects and odd hosts; oracle: only allowed destinations are contacted",
	"redirect":       "request paths and parameters with scheme-relative and encoded forms; oracle: Location stays same-origin or allow-listed",
	"xml":            "entity, depth and size stress documents; oracle: bounded time and memory, strict structure",
	"yaml":           "alias, anchor, depth and size stress documents; oracle: bounded time and memory, no unknown-key acceptance",
	"json-decode":    "oversized and deeply nested bodies behind the handler; oracle: body limit applies before decode",
	"crypto-compare": "pairs differing at each byte position; oracle: constant-time helper on every path, equal inputs accepted",
	"crypto-prim":    "malformed keys, lengths and encodings; oracle: error not panic, no key material in the message",
	"reflect":        "values of every kind the caller can supply; oracle: no panic, no write to unexported state",
	"unsafe":         "boundary lengths and alignment; oracle: no out-of-range access under -race and checkptr",
	"readall":        "a stream that never ends behind the handler or parser; oracle: read stops at the configured limit",
}

// WriteMD writes the top-n gap list with state counts.
func WriteMD(w *bufio.Writer, rows []Out, top int) {
	counts := map[string]int{}
	ranked := 0
	for _, o := range rows {
		if o.Product == "y" {
			counts[o.State]++
		}
		if o.Rank > 0 {
			ranked++
		}
	}
	say(w, "# Sink coverage gap (generated)\n\nGenerated by `scripts/fuzz/sast-coverage-gap.sh`; design and limits: `docs/fuzzing/sast-coverage-gap-design.md`.\n\n")
	say(w, "Product sink rows: %d (fuzz-replay %d, unit-only %d, reached-over-the-network %d, neither %d). Ranked (not run by fuzz replay): %d.\n\n",
		counts["fuzz-replay"]+counts["unit-only"]+counts["reached-over-the-network"]+counts["neither"],
		counts["fuzz-replay"], counts["unit-only"], counts["reached-over-the-network"], counts["neither"], ranked)
	say(w, "| # | score | state | sink | what a harness needs |\n|---|---|---|---|---|\n")
	n := 0
	sorted := append([]Out(nil), rows...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return sorted[i].Rank > 0 && (sorted[j].Rank == 0 || sorted[i].Rank < sorted[j].Rank)
	})
	for _, o := range sorted {
		if o.Rank == 0 || n >= top {
			break
		}
		n++
		say(w, "| %d | %d | %s | `%s:%d` %s (%s) | %s |\n", o.Rank, o.Score, o.State, o.File, o.Line, o.Func, o.Class, hints[o.Class])
	}
}
