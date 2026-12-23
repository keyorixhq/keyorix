// Command sast2fuzz turns static-analysis alerts (SARIF from CodeQL, gosec or
// Semgrep) into inert in-wall fuzz harness skeletons with sink-reached
// beacons, groups alerts behind shared call-graph chokepoints, and annotates
// each alert from a fuzz log plus a coverage profile. Offline, deterministic.
//
//	sast2fuzz emit     -sarif a.sarif[,b.sarif] [-root .] [-out .scratch/sast2fuzz]
//	sast2fuzz cluster  (-sarif f | -sinks file:line:kind,...) [-root .] [-patterns ./...] [-algo vta|cha] [-min 2] [-out dir] [-explain]
//	sast2fuzz classify -manifest dir/MANIFEST.tsv [-cover a.cover,...] [-log fuzz.log,...] [-out verdicts.tsv]
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/tools/sast2fuzz"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "emit":
		err = runEmit(os.Args[2:], false)
	case "cluster":
		err = runEmit(os.Args[2:], true)
	case "classify":
		err = runClassify(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sast2fuzz:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: sast2fuzz emit|cluster|classify [flags]  (sast2fuzz <cmd> -h for flags)")
	os.Exit(2)
}

func logf(format string, a ...any) { fmt.Fprintf(os.Stderr, "sast2fuzz: "+format+"\n", a...) }

func split(s string) []string {
	var out []string
	for f := range strings.SplitSeq(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// checkOut refuses an output dir the go tool would compile: inside the module
// it must sit under a directory the go tool ignores (leading "." or "_", or
// testdata), so an unreviewed skeleton never joins `go test ./...`.
func checkOut(root, out string) error {
	ar, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	ao, err := filepath.Abs(out)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(ar, ao)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil // outside the module
	}
	first, _, _ := strings.Cut(filepath.ToSlash(rel), "/")
	if first == "." || !(strings.HasPrefix(first, ".") || strings.HasPrefix(first, "_") || first == "testdata") {
		return fmt.Errorf("-out %s is inside the module where the go tool would compile the skeletons; use .scratch/sast2fuzz or a dir outside the repo", out)
	}
	return nil
}

func runEmit(args []string, cluster bool) error {
	name := "emit"
	if cluster {
		name = "cluster"
	}
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	sarif := fs.String("sarif", "", "comma-separated SARIF 2.1.0 files")
	root := fs.String("root", ".", "module root the SARIF paths are relative to")
	out := fs.String("out", ".scratch/sast2fuzz", "output dir for skeletons and MANIFEST.tsv")
	sinks := fs.String("sinks", "", "cluster only: SARIF-free sinks file:line:kind, comma-separated")
	patterns := fs.String("patterns", "./...", "cluster only: packages to build the call graph from (must cover every caller)")
	algo := fs.String("algo", "vta", "cluster only: call graph, vta or cha")
	minN := fs.Int("min", 2, "cluster only: minimum alerts per cluster")
	explain := fs.Bool("explain", false, "cluster only: print each alert's dominator chain to stderr")
	_ = fs.Parse(args)
	if *sarif == "" && (!cluster || *sinks == "") {
		return fmt.Errorf("%s: -sarif is required (cluster also accepts -sinks)", name)
	}
	if err := checkOut(*root, *out); err != nil {
		return err
	}
	module, err := sast2fuzz.ModulePath(*root)
	if err != nil {
		return err
	}
	var alerts []sast2fuzz.Alert
	if *sarif != "" {
		if alerts, err = sast2fuzz.LoadSARIF(*root, split(*sarif)...); err != nil {
			return err
		}
	}
	for _, s := range split(*sinks) {
		a, err := sast2fuzz.ParseSinkSpec(s)
		if err != nil {
			return err
		}
		alerts = append(alerts, a)
	}
	sast2fuzz.SortAlerts(alerts)
	skipped := map[string]int{}
	for _, a := range alerts {
		if a.Skip != "" {
			skipped[a.Skip]++
		}
	}
	logf("%d alert location(s) after dedup, %d skipped %v", len(alerts), sum(skipped), skipped)

	var plan *sast2fuzz.Plan
	if cluster {
		start := time.Now()
		logf("loading %s under %s and building the %s call graph (whole-module: seconds to minutes)...", *patterns, *root, *algo)
		res, err := sast2fuzz.ClusterAlerts(sast2fuzz.ClusterOptions{Root: *root, Patterns: split(*patterns), Algo: *algo, Min: *minN}, module, alerts)
		if err != nil {
			return err
		}
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		logf("call graph: %d functions, built in %s, Go runtime memory high-water %d MiB", res.Funcs, time.Since(start).Round(time.Second), ms.Sys>>20)
		if *explain {
			ids := make([]string, 0, len(res.Chains))
			for id := range res.Chains {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			for _, id := range ids {
				logf("chain %s: %s", id, strings.Join(res.Chains[id], " <- "))
			}
		}
		for _, c := range res.Plan.Clusters {
			logf("cluster %s: %d alert(s) behind %s", c.ID, len(c.Alerts), c.Chokepoint)
		}
		plan = res.Plan
	} else {
		plan = sast2fuzz.Emit(*root, module, alerts)
	}
	n, err := plan.Write(*out)
	if err != nil {
		return err
	}
	logf("wrote %d file(s) (%d harness skeleton(s), all inert until reviewed) to %s", n, len(plan.Harness), *out)
	return nil
}

func sum(m map[string]int) int {
	t := 0
	for _, v := range m {
		t += v
	}
	return t
}

func runClassify(args []string) error {
	fs := flag.NewFlagSet("classify", flag.ExitOnError)
	manifest := fs.String("manifest", "", "MANIFEST.tsv written by emit or cluster")
	covers := fs.String("cover", "", "comma-separated coverage profiles (go test -coverpkg=... -coverprofile=...)")
	logs := fs.String("log", "", "comma-separated fuzz run logs")
	out := fs.String("out", "", "write the verdict TSV here instead of stdout")
	_ = fs.Parse(args)
	if *manifest == "" {
		return fmt.Errorf("classify: -manifest is required")
	}
	mf, err := os.Open(*manifest) // #nosec G304 -- operator-named input file (CLI flag)
	if err != nil {
		return err
	}
	module, rows, err := sast2fuzz.ReadManifest(mf)
	_ = mf.Close()
	if err != nil {
		return err
	}
	cov := &sast2fuzz.Coverage{}
	for _, c := range split(*covers) {
		f, err := os.Open(c) // #nosec G304 -- operator-named coverage profile (CLI flag)
		if err != nil {
			return err
		}
		err = cov.AddProfile(module, f)
		_ = f.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", c, err)
		}
	}
	lg := &sast2fuzz.FuzzLog{}
	for _, l := range split(*logs) {
		f, err := os.Open(l) // #nosec G304 -- operator-named fuzz log (CLI flag)
		if err != nil {
			return err
		}
		err = lg.AddLog(f)
		_ = f.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", l, err)
		}
	}
	if *covers == "" {
		logf("no -cover given: every emitted alert will be not-reached")
	}
	vs := sast2fuzz.Classify(rows, cov, lg)
	counts := map[string]int{}
	for _, v := range vs {
		counts[v.Class]++
	}
	logf("%d alert(s): %d validated, %d reached-clean, %d not-reached, %d out-of-scope", len(vs),
		counts[sast2fuzz.Validated], counts[sast2fuzz.ReachedClean], counts[sast2fuzz.NotReached], counts[sast2fuzz.OutOfScope])
	tsv := sast2fuzz.VerdictsTSV(vs)
	if *out == "" {
		_, err = os.Stdout.Write(tsv)
		return err
	}
	return os.WriteFile(*out, tsv, 0o600)
}
