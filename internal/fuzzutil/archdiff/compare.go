package archdiff

import (
	"fmt"
	"io"
	"sort"
	"strings"
)

// TargetStat is the comparison of one target.
type TargetStat struct {
	Target    string
	Compared  int // seeds present on both sides
	Equal     int
	Different int
	MissingA  int // seeds present only in B
	MissingB  int // seeds present only in A
	Diff      []string
	OnlyA     []string
	OnlyB     []string
}

// Result is the comparison of two digest directories.
type Result struct {
	Targets  []TargetStat
	Warnings []string // run contexts that make the comparison unreliable
}

// Differences reports whether any seed differed or was missing on one side.
func (r Result) Differences() bool {
	for _, t := range r.Targets {
		if t.Different > 0 || t.MissingA > 0 || t.MissingB > 0 {
			return true
		}
	}
	return false
}

// Compare matches records by target and seed sha256.
func Compare(a, b Digests) Result {
	names := map[string]bool{}
	for t := range a {
		names[t] = true
	}
	for t := range b {
		names[t] = true
	}
	var res Result
	for _, t := range sortedKeys(names) {
		st := TargetStat{Target: t}
		seeds := map[string]bool{}
		for s := range a[t] {
			seeds[s] = true
		}
		for s := range b[t] {
			seeds[s] = true
		}
		for _, s := range sortedKeys(seeds) {
			la, okA := a[t][s]
			lb, okB := b[t][s]
			switch {
			case okA && okB:
				st.Compared++
				if la.Digest == lb.Digest {
					st.Equal++
				} else {
					st.Different++
					st.Diff = append(st.Diff, s)
				}
			case okA:
				st.MissingB++
				st.OnlyA = append(st.OnlyA, s)
			default:
				st.MissingA++
				st.OnlyB = append(st.OnlyB, s)
			}
		}
		res.Targets = append(res.Targets, st)
	}
	res.Warnings = contextWarnings(a, b)
	return res
}

func contexts(d Digests) (goVers, commits, arches, oses map[string]bool) {
	goVers, commits, arches, oses = map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, seeds := range d {
		for _, l := range seeds {
			goVers[l.GoVersion] = true
			commits[l.Commit] = true
			arches[l.GOARCH] = true
			oses[l.GOOS] = true
		}
	}
	return
}

func join(m map[string]bool) string { return strings.Join(sortedKeys(m), ",") }

func contextWarnings(a, b Digests) []string {
	var w []string
	gvA, cA, aA, oA := contexts(a)
	gvB, cB, aB, oB := contexts(b)
	if join(gvA) != join(gvB) || len(gvA) > 1 {
		w = append(w, fmt.Sprintf("Go version differs or is mixed: A=%s B=%s", join(gvA), join(gvB)))
	}
	if join(cA) != join(cB) || len(cA) > 1 {
		w = append(w, fmt.Sprintf("commit differs or is mixed: A=%s B=%s", join(cA), join(cB)))
	}
	if join(oA) != join(oB) {
		w = append(w, fmt.Sprintf("GOOS differs: A=%s B=%s: a difference may be OS-dependent, not architecture-dependent", join(oA), join(oB)))
	}
	if join(aA) == join(aB) && join(oA) == join(oB) && len(aA) == 1 {
		w = append(w, fmt.Sprintf("both sides ran on GOOS=%s GOARCH=%s: nothing architecture-related can differ", join(oA), join(aA)))
	}
	return w
}

// Print writes the per-target table, the differences and the warnings. It prints target
// names and seed sha256 only.
func (r Result) Print(w io.Writer) {
	pf := func(format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) }
	pf("%-48s %9s %7s %9s %10s %10s\n", "target", "compared", "equal", "different", "missing-A", "missing-B")
	var tot TargetStat
	for _, t := range r.Targets {
		pf("%-48s %9d %7d %9d %10d %10d\n", t.Target, t.Compared, t.Equal, t.Different, t.MissingA, t.MissingB)
		tot.Compared += t.Compared
		tot.Equal += t.Equal
		tot.Different += t.Different
		tot.MissingA += t.MissingA
		tot.MissingB += t.MissingB
	}
	pf("%-48s %9d %7d %9d %10d %10d\n", fmt.Sprintf("TOTAL (%d targets)", len(r.Targets)), tot.Compared, tot.Equal, tot.Different, tot.MissingA, tot.MissingB)
	diffs := append([]TargetStat(nil), r.Targets...)
	sort.SliceStable(diffs, func(i, j int) bool { return diffs[i].Target < diffs[j].Target })
	for _, t := range diffs {
		for _, s := range t.Diff {
			pf("DIFF\t%s\t%s\n", t.Target, s)
		}
		for _, s := range t.OnlyA {
			pf("MISSING-B\t%s\t%s\n", t.Target, s)
		}
		for _, s := range t.OnlyB {
			pf("MISSING-A\t%s\t%s\n", t.Target, s)
		}
	}
	for _, m := range r.Warnings {
		pf("WARNING\t%s\n", m)
	}
}
