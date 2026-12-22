// Command sastemit lists uncovered sink tuples from a sinkinv scan and writes
// draft fuzz tests for them. It generates leads only: see
// docs/fuzzing/sast-emit.md.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/keyorixhq/keyorix/tools/sastemit"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: sastemit extract|emit [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "extract":
		err = runExtract(os.Args[2:])
	case "emit":
		err = runEmit(os.Args[2:])
	default:
		err = fmt.Errorf("unknown subcommand %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sastemit:", err)
		os.Exit(1)
	}
}

func moduleOf(root string) (string, error) {
	b, err := os.ReadFile(filepath.Join(root, "go.mod")) // #nosec G304 -- operator-named module root plus a constant name
	if err != nil {
		return "", err
	}
	for l := range strings.SplitSeq(string(b), "\n") {
		if m, ok := strings.CutPrefix(l, "module "); ok {
			return strings.TrimSpace(m), nil
		}
	}
	return "", fmt.Errorf("no module line in %s/go.mod", root)
}

func runEmit(args []string) error {
	fs := flag.NewFlagSet("emit", flag.ExitOnError)
	root := fs.String("root", ".", "module root")
	tuples := fs.String("tuples", "", "output of `sastemit extract` (required)")
	out := fs.String("out", sastemit.DefaultOut, "output directory; must contain a directory starting with . or _")
	top := fs.Int("top", 0, "emit the first N tuples (0: all)")
	_ = fs.Parse(args)
	if *tuples == "" {
		return fmt.Errorf("emit: -tuples is required")
	}
	ts, err := sastemit.ReadTSV(*tuples)
	if err != nil {
		return err
	}
	if *top > 0 && len(ts) > *top {
		ts = ts[:*top]
	}
	rows, err := sastemit.Emit(*root, *out, ts)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "sastemit: emit: %d tuples, manifest %s/MANIFEST.tsv\n", len(rows)-1, *out)
	return nil
}

func runExtract(args []string) error {
	fs := flag.NewFlagSet("extract", flag.ExitOnError)
	root := fs.String("root", ".", "module root")
	scan := fs.String("scan", "", "output of `sinkinv scan` (required)")
	gap := fs.String("gap", "", "optional coverage-gap table (docs/fuzzing/sast-coverage-gap.tsv)")
	top := fs.Int("top", 0, "keep the first N tuples (0: all)")
	all := fs.Bool("all", false, "keep rows the default filter drops (unreachable, has a harness, behind a wall)")
	_ = fs.Parse(args)
	if *scan == "" {
		return fmt.Errorf("extract: -scan is required (go run ./tools/sinkinv scan --root . > scan.tsv)")
	}
	mod, err := moduleOf(*root)
	if err != nil {
		return err
	}
	rows, err := sastemit.ReadScan(*scan)
	if err != nil {
		return err
	}
	opt := sastemit.Options{Root: *root, Module: mod, Scan: rows, All: *all}
	if *gap != "" {
		if opt.Gap, err = sastemit.ReadGap(*gap); err != nil {
			return err
		}
	}
	fmt.Fprintf(os.Stderr, "sastemit: extract: %d inventory rows from %s, walking %s\n", len(rows), *scan, *root)
	res, err := sastemit.Extract(opt)
	if err != nil {
		return err
	}
	ts := res.Tuples
	if *top > 0 && len(ts) > *top {
		ts = ts[:*top]
	}
	if err := sastemit.WriteTSV(os.Stdout, ts); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "sastemit: extract: %d tuples written (%d kept before -top)\n", len(ts), len(res.Tuples))
	for _, m := range []struct {
		what string
		m    map[string]int
	}{{"dropped", res.Dropped}, {"skipped", res.Skipped}} {
		keys := make([]string, 0, len(m.m))
		for k := range m.m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(os.Stderr, "sastemit: extract: %s %s: %d\n", m.what, k, m.m[k])
		}
	}
	return nil
}
