package main

import (
	"bufio"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
)

// Tri-state used for every "reached by X" column. Unknown means the source
// did not measure the function (no profile given, or the function's file has
// no instrumented block in the profile); it is never folded into "no".
const (
	yes     = "yes"
	no      = "no"
	unknown = "unknown"
)

// FuncRow is one function of the module with its coverage state per source.
type FuncRow struct {
	Package    string   `json:"package"`
	File       string   `json:"file"`
	Func       string   `json:"func"`
	Lines      [2]int   `json:"lines"`
	Replay     string   `json:"replay"`
	DAST       string   `json:"dast"`
	Sinks      []string `json:"sinks,omitempty"` // sorted distinct sink classes
	SinkRows   int      `json:"sink_rows"`
	EntryReach bool     `json:"entry_reachable"`
	Entry      string   `json:"nearest_entry,omitempty"` // file|func of the nearest entry function
	Depth      int      `json:"entry_depth,omitempty"`
	Recent     bool     `json:"recent"`
	ADR        bool     `json:"adr_row"`
	Score      int      `json:"score,omitempty"`
	Rank       int      `json:"rank,omitempty"`
}

// state asks one profile about the function's extent. nil profile -> unknown;
// a profile with no instrumented block in the extent -> unknown too (the
// function is outside -coverpkg or has no statements, so "no" would be a claim
// the profile cannot back); otherwise yes if any block in the extent ran.
func state(p Profile, f Func) string {
	if p == nil {
		return unknown
	}
	inst := false
	for _, b := range p[f.File] {
		if b.e < f.Start || b.s > f.End {
			continue
		}
		inst = true
		if b.n > 0 {
			return yes
		}
	}
	if inst {
		return no
	}
	return unknown
}

// NeverMap joins the function view with the sink rows and the profiles.
// Backlog membership (Rank > 0): a product function with at least one sink,
// reachable from an entry function, whose replay state is "no" and whose DAST
// state is not "yes" (no or unknown).
func NeverMap(rows []Row, funcs []Func, in Inputs) []FuncRow {
	type key struct{ file, fn string }
	sinks := map[key]map[string]bool{}
	nrows := map[key]int{}
	for _, r := range rows {
		k := key{r.File, r.Func}
		if sinks[k] == nil {
			sinks[k] = map[string]bool{}
		}
		sinks[k][r.Class] = true
		nrows[k]++
	}
	// Package-level sinks have no declaration extent: give each file one
	// pseudo-function spanning its package-level sink lines.
	pl := map[string]*Func{}
	for _, r := range rows {
		if r.Func != "<package-level>" {
			continue
		}
		f := pl[r.File]
		if f == nil {
			f = &Func{File: r.File, Dir: dirOf(r.File), Name: r.Func, Start: r.Line, End: r.Line}
			pl[r.File] = f
		}
		f.Start, f.End = min(f.Start, r.Line), max(f.End, r.Line)
	}
	all := append([]Func(nil), funcs...)
	files := make([]string, 0, len(pl))
	for f := range pl {
		files = append(files, f)
	}
	sort.Strings(files)
	for _, f := range files {
		all = append(all, *pl[f])
	}
	out := make([]FuncRow, 0, len(all))
	for _, f := range all {
		fr := FuncRow{Package: f.Dir, File: f.File, Func: f.Name, Lines: [2]int{f.Start, f.End},
			Replay: state(in.Fuzz, f), DAST: state(in.DAST, f), EntryReach: f.Reach, Entry: f.Entry, Depth: f.Depth,
			Recent: in.Recent[f.File], ADR: in.ADRDirs[f.Dir]}
		k := key{f.File, f.Name}
		for c := range sinks[k] {
			fr.Sinks = append(fr.Sinks, c)
		}
		sort.Strings(fr.Sinks)
		fr.SinkRows = nrows[k]
		out = append(out, fr)
	}
	var order []int
	for i := range out {
		o := &out[i]
		if !product(o.File) || len(o.Sinks) == 0 || !o.EntryReach || o.Replay != no || o.DAST == yes {
			continue
		}
		best := 0
		for _, c := range o.Sinks {
			best = max(best, weights[c])
		}
		o.Score = best + len(o.Sinks) - 1 + boolInt(o.Recent)*2 + boolInt(!o.ADR)*2
		order = append(order, i)
	}
	sort.SliceStable(order, func(a, b int) bool {
		x, y := out[order[a]], out[order[b]]
		if x.Score != y.Score {
			return x.Score > y.Score
		}
		if x.Depth != y.Depth {
			return x.Depth < y.Depth // nearer to an entry point first
		}
		if x.File != y.File {
			return x.File < y.File
		}
		return x.Lines[0] < y.Lines[0]
	})
	for r, i := range order {
		out[i].Rank = r + 1
	}
	return out
}

// Packages aggregates per package directory, sorted by name.
func Packages(rows []FuncRow) []PkgAgg {
	m := map[string]*PkgAgg{}
	for _, r := range rows {
		a := m[r.Package]
		if a == nil {
			a = &PkgAgg{Package: r.Package}
			m[r.Package] = a
		}
		a.Funcs++
		switch r.Replay {
		case yes:
			a.ReplayYes++
		case no:
			a.ReplayNo++
		default:
			a.ReplayUnknown++
		}
		switch r.DAST {
		case yes:
			a.DASTYes++
		case no:
			a.DASTNo++
		default:
			a.DASTUnknown++
		}
		a.SinkFuncs += boolInt(len(r.Sinks) > 0)
		a.EntryReach += boolInt(r.EntryReach)
		a.Backlog += boolInt(r.Rank > 0)
	}
	out := make([]PkgAgg, 0, len(m))
	for _, a := range m {
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Package < out[j].Package })
	return out
}

// PkgAgg is the per-package roll-up written to the Markdown and JSON.
type PkgAgg struct {
	Package       string `json:"package"`
	Funcs         int    `json:"funcs"`
	ReplayYes     int    `json:"replay_yes"`
	ReplayNo      int    `json:"replay_no"`
	ReplayUnknown int    `json:"replay_unknown"`
	DASTYes       int    `json:"dast_yes"`
	DASTNo        int    `json:"dast_no"`
	DASTUnknown   int    `json:"dast_unknown"`
	SinkFuncs     int    `json:"funcs_with_sink"`
	EntryReach    int    `json:"entry_reachable"`
	Backlog       int    `json:"backlog"`
}

// NeverDoc is the JSON document. Digest-only: paths, names, classes, counts.
type NeverDoc struct {
	DASTGiven bool      `json:"dast_profile_given"`
	Note      string    `json:"note"`
	Packages  []PkgAgg  `json:"packages"`
	Backlog   []FuncRow `json:"backlog"`
	Funcs     []FuncRow `json:"functions"`
}

const neverNote = "replay/dast: yes = a covered block inside the function ran; no = instrumented, none ran; unknown = no profile or function not instrumented. Entry reach is a name-based over-approximate call graph (syntax only). Digest-only: no source text, no inputs."

func backlogOf(rows []FuncRow, top int) []FuncRow {
	var b []FuncRow
	for _, r := range rows {
		if r.Rank > 0 {
			b = append(b, r)
		}
	}
	sort.Slice(b, func(i, j int) bool { return b[i].Rank < b[j].Rank })
	if top >= 0 && len(b) > top {
		b = b[:top]
	}
	return b
}

// WriteNeverJSON writes the full document (all functions, backlog limited to top).
func WriteNeverJSON(w *bufio.Writer, rows []FuncRow, dast bool, top int) error {
	d := NeverDoc{DASTGiven: dast, Note: neverNote, Packages: Packages(rows), Backlog: backlogOf(rows, top), Funcs: rows}
	e := json.NewEncoder(w)
	e.SetIndent("", " ")
	return e.Encode(d)
}

// WriteNeverMD writes the per-package table and the top-n backlog.
func WriteNeverMD(w *bufio.Writer, rows []FuncRow, dast bool, top int) {
	say(w, "# Never-reached map (generated)\n\nDesign: `docs/fuzzing/never-reached.md`. %s\n\n", neverNote)
	if !dast {
		say(w, "**No DAST profile was given: every DAST column is `unknown`, not `no`.** The backlog below is therefore \"not run by replay\" and may include code a DAST run reaches.\n\n")
	}
	say(w, "## Packages\n\n| package | funcs | replay yes/no/unknown | dast yes/no/unknown | funcs with sink | entry-reachable | backlog |\n|---|---|---|---|---|---|---|\n")
	for _, a := range Packages(rows) {
		say(w, "| `%s` | %d | %d/%d/%d | %d/%d/%d | %d | %d | %d |\n", a.Package, a.Funcs, a.ReplayYes, a.ReplayNo, a.ReplayUnknown,
			a.DASTYes, a.DASTNo, a.DASTUnknown, a.SinkFuncs, a.EntryReach, a.Backlog)
	}
	say(w, "\n## Backlog: neither, with a sink, reachable from an entry point (top %d)\n\n", top)
	say(w, "| # | score | function | sinks | replay | dast | nearest entry (hops) |\n|---|---|---|---|---|---|---|\n")
	for _, r := range backlogOf(rows, top) {
		say(w, "| %d | %d | `%s:%d` %s | %s | %s | %s | `%s` (%d) |\n", r.Rank, r.Score, r.File, r.Lines[0], r.Func,
			strings.Join(r.Sinks, ", "), r.Replay, r.DAST, r.Entry, r.Depth)
	}
}

// WriteFuncsTSV writes one line per function.
func WriteFuncsTSV(w *bufio.Writer, rows []FuncRow) {
	say(w, "package\tfile\tstart\tend\tfunc\treplay\tdast\tsinks\tentry_reachable\tnearest_entry\thops\trecent\tadr_row\trank\n")
	for _, r := range rows {
		rank := ""
		if r.Rank > 0 {
			rank = strconv.Itoa(r.Rank)
		}
		say(w, "%s\t%s\t%d\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\n", r.Package, r.File, r.Lines[0], r.Lines[1], r.Func, r.Replay, r.DAST,
			strings.Join(r.Sinks, ","), yn(r.EntryReach), r.Entry, r.Depth, yn(r.Recent), yn(r.ADR), rank)
	}
}
