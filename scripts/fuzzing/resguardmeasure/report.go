package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// row is one meter of one seed, cold next to warm.
type row struct {
	Key                seedKey
	Meter              string
	Cold, Warm         cell
	ColdStatus, WarmSt string
	ColdOver, ColdWarm float64 // cold/ceiling, cold/warm (0 = not computable)
	WarmOver           float64
	Flags              []string
	hasCold, hasWarm   bool
}

func ratio(a, b float64) float64 {
	if b <= 0 {
		return 0
	}
	return a / b
}

// buildRows joins the cold and warm maps and applies the flag rules to the fatal
// (non-advisory) meters: cold above 70% of the ceiling, cold/warm above 1.5 (only when
// the cold cost is at least 5% of the ceiling, below that the ratio is noise), and a seed
// that fails its own budget in a fresh process.
func buildRows(res *result) []row {
	keys := map[seedKey]bool{}
	for k := range res.Cold {
		keys[k] = true
	}
	for k := range res.Warm {
		keys[k] = true
	}
	var sorted []seedKey
	for k := range keys {
		sorted = append(sorted, k)
	}
	sort.Slice(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		if a.Pkg != b.Pkg {
			return a.Pkg < b.Pkg
		}
		if a.Func != b.Func {
			return a.Func < b.Func
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		return a.Seed < b.Seed
	})
	var rows []row
	for _, k := range sorted {
		c, w := res.Cold[k], res.Warm[k]
		names := map[string]bool{}
		if c != nil {
			for n := range c.Meters {
				names[n] = true
			}
		}
		if w != nil {
			for n := range w.Meters {
				names[n] = true
			}
		}
		var ms []string
		for n := range names {
			ms = append(ms, n)
		}
		sort.Strings(ms)
		for _, m := range ms {
			r := row{Key: k, Meter: m}
			if c != nil {
				r.Cold, r.hasCold = c.Meters[m]
				r.ColdStatus = c.Status
			}
			if w != nil {
				r.Warm, r.hasWarm = w.Meters[m]
				r.WarmSt = w.Status
			}
			ceil := r.Cold.Ceil
			if !r.hasCold {
				ceil = r.Warm.Ceil
			}
			r.ColdOver = ratio(r.Cold.V, ceil)
			r.WarmOver = ratio(r.Warm.V, ceil)
			r.ColdWarm = ratio(r.Cold.V, r.Warm.V)
			fatal := !r.Cold.Advisory && !r.Warm.Advisory
			if fatal && r.hasCold {
				if r.ColdOver > flagColdOverCeiling {
					r.Flags = append(r.Flags, "COLD>70%")
				}
				if r.hasWarm && r.ColdWarm > flagColdOverWarm && r.ColdOver >= ratioNoiseFloor {
					r.Flags = append(r.Flags, "COLD/WARM>1.5")
				}
				if r.ColdStatus == "FAIL" {
					r.Flags = append(r.Flags, "FAILS-COLD")
				}
			}
			rows = append(rows, r)
		}
	}
	return rows
}

func writeResults(out string, res *result) {
	rows := buildRows(res)

	var sb strings.Builder
	sb.WriteString("pkg\tfunc\tseed\ttarget\tmeter\tcold\twarm\tceiling\tmode\tadvisory\tcold/ceil\twarm/ceil\tcold/warm\tcold_status\twarm_status\tflags\n")
	for _, r := range rows {
		mode := "slope"
		if r.Cold.Abs || r.Warm.Abs {
			mode = "abs"
		}
		ceil := r.Cold.Ceil
		if !r.hasCold {
			ceil = r.Warm.Ceil
		}
		fmt.Fprintf(&sb, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%.0f\t%s\t%v\t%s\t%s\t%s\t%s\t%s\t%s\n",
			r.Key.Pkg, r.Key.Func, r.Key.Seed, r.Key.Target, r.Meter,
			num(r.Cold, r.hasCold), num(r.Warm, r.hasWarm), ceil, mode, r.Cold.Advisory || r.Warm.Advisory,
			pct(r.ColdOver), pct(r.WarmOver), x(r.ColdWarm), r.ColdStatus, r.WarmSt, strings.Join(r.Flags, ","))
	}
	write(filepath.Join(out, "results.tsv"), sb.String())

	// per-target rollup
	type agg struct {
		Seeds, ColdSeeds, WarmSeeds, Fails int
		WorstCold, WorstRatio              row
		Flags                              map[string]int
		replay                             map[string]bool
	}
	by := map[string]*agg{}
	get := func(t string) *agg {
		a := by[t]
		if a == nil {
			a = &agg{Flags: map[string]int{}, replay: map[string]bool{}}
			by[t] = a
		}
		return a
	}
	for k, st := range res.Cold {
		a := get(k.Target)
		a.ColdSeeds++
		if st.Status == "FAIL" {
			a.Fails++
		}
	}
	for k := range res.Warm {
		get(k.Target).WarmSeeds++
	}
	for _, r := range rows {
		a := get(r.Key.Target)
		if r.Cold.Advisory || !r.hasCold {
			continue
		}
		if r.ColdOver > a.WorstCold.ColdOver {
			a.WorstCold = r
		}
		if r.hasWarm && r.ColdOver >= ratioNoiseFloor && r.ColdWarm > a.WorstRatio.ColdWarm {
			a.WorstRatio = r
		}
		for _, f := range r.Flags {
			a.Flags[f]++
		}
	}
	var names []string
	for t := range by {
		names = append(names, t)
	}
	sort.Strings(names)
	var tb strings.Builder
	tb.WriteString("target\tbudget_file\tcalib_seeds\tcold_seeds\tcold_fails\tworst_cold/ceil\t(meter,seed)\tworst_cold/warm\t(meter,seed)\tflags\n")
	for _, t := range names {
		a := by[t]
		bf := res.Targets[t]
		file, calib := "?", 0
		if bf != nil {
			file, calib = bf.Path, bf.Seeds
		}
		var fl []string
		for f, n := range a.Flags {
			fl = append(fl, fmt.Sprintf("%s×%d", f, n))
		}
		sort.Strings(fl)
		fmt.Fprintf(&tb, "%s\t%s\t%d\t%d\t%d\t%s\t%s,%s\t%s\t%s,%s\t%s\n", t, file, calib, a.ColdSeeds, a.Fails,
			pct(a.WorstCold.ColdOver), a.WorstCold.Meter, a.WorstCold.Key.Seed,
			x(a.WorstRatio.ColdWarm), a.WorstRatio.Meter, a.WorstRatio.Key.Seed, strings.Join(fl, " "))
	}
	write(filepath.Join(out, "targets.tsv"), tb.String())
	write(filepath.Join(out, "budgets.tsv"), budgetTable(res))

	// seeds that were replayed but produced no cold sample (skipped before Check,
	// or the harness never reached it): listed, never silently dropped.
	var ns strings.Builder
	for fn, seeds := range res.Replay {
		pkg, f, _ := strings.Cut(fn, "/")
		_ = f
		for _, s := range seeds {
			name := s[strings.Index(s, "/")+1:]
			found := false
			for k := range res.Cold {
				if k.Pkg == pkg && k.Func == strings.TrimPrefix(fn, pkg+"/") && k.Seed == name {
					found = true
					break
				}
			}
			if !found {
				fmt.Fprintf(&ns, "%s\t%s\n", fn, name)
			}
		}
	}
	write(filepath.Join(out, "nosample.tsv"), ns.String())

	nflag := 0
	for _, r := range rows {
		if len(r.Flags) > 0 {
			nflag++
		}
	}
	logf("%d rows, %d flagged; %d targets; files: results.tsv targets.tsv nosample.tsv raw.jsonl", len(rows), nflag, len(names))
}

// budgetTable lists every budget file: target, file, calibration corpus size and each
// meter with its absolute ceiling (AbsMax) and "[abs]" when it is judged by AbsMax alone.
func budgetTable(res *result) string {
	var names []string
	for t := range res.Targets {
		names = append(names, t)
	}
	sort.Strings(names)
	var sb strings.Builder
	sb.WriteString("target\tbudget_file\tcalib_seeds\tmeters (abs_max, [abs] = absolute mode)\n")
	for _, t := range names {
		b := res.Targets[t]
		var ms []string
		for m, v := range b.Meters {
			s := fmt.Sprintf("%s=%.0f", m, v.AbsMax)
			if v.Mode == "absolute" {
				s += "[abs]"
			}
			ms = append(ms, s)
		}
		sort.Strings(ms)
		fmt.Fprintf(&sb, "%s\t%s\t%d\t%s\n", t, b.Path, b.Seeds, strings.Join(ms, " "))
	}
	return sb.String()
}

func num(c cell, ok bool) string {
	if !ok {
		return "-"
	}
	return fmt.Sprintf("%.0f", c.V)
}

func pct(r float64) string {
	if r == 0 {
		return "-"
	}
	return fmt.Sprintf("%.1f%%", r*100)
}

func x(r float64) string {
	if r == 0 {
		return "-"
	}
	return fmt.Sprintf("%.2fx", r)
}

func write(path, s string) {
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "resguardmeasure: %v\n", err)
		os.Exit(1)
	}
}
