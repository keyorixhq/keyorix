package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

func main() {
	root := flag.String("root", ".", "repository root")
	out := flag.String("out", ".scratch/fuzz-seeds", "output directory (mirrors <pkg>/testdata/fuzz/<Target>/); outside testdata by default")
	into := flag.Bool("into-testdata", false, "write into <root>/<pkg>/testdata/fuzz/<Target>/ instead of -out; requires -only")
	only := flag.String("only", "", "comma-separated targets to emit (default all)")
	flag.Parse()

	if err := run(*root, *out, *into, *only); err != nil {
		fmt.Fprintln(os.Stderr, "seeds: error:", err)
		os.Exit(1)
	}
}

func run(root, out string, into bool, only string) error {
	var want []string
	if only != "" {
		want = strings.Split(only, ",")
	}
	if into && len(want) == 0 {
		return errors.New("-into-testdata needs -only <targets>: seeds are committed per target, only where they helped")
	}
	base := out
	if into {
		base = root
	}
	fmt.Fprintf(os.Stderr, "seeds: generating from %s, writing under %s\n", root, base)
	seeds, err := Generate(root)
	if err != nil {
		return err
	}
	counts := map[string]int{}
	for _, s := range seeds {
		if len(want) > 0 && !slices.Contains(want, s.Target) {
			continue
		}
		b := s.File()
		if len(b) >= MaxSeedBytes {
			return fmt.Errorf("%s %s: seed of %d bytes, limit %d", s.Target, s.Name(), len(b), MaxSeedBytes)
		}
		dir := filepath.Join(base, s.Dir, "testdata", "fuzz", s.Target)
		if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- committed corpus directory, not secret material
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, s.Name()), b, 0o644); err != nil { // #nosec G306 -- committed corpus file, world-readable like the rest of the repo
			return err
		}
		counts[s.Target]++
	}
	if len(counts) == 0 {
		return fmt.Errorf("no seeds for -only %q", only)
	}
	targets := make([]string, 0, len(counts))
	for t := range counts {
		targets = append(targets, t)
	}
	slices.Sort(targets)
	for _, t := range targets {
		fmt.Fprintf(os.Stderr, "seeds: %s: %d files\n", t, counts[t])
	}
	fmt.Fprintln(os.Stderr, "seeds: done")
	return nil
}
