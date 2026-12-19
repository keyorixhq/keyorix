// Command sinkinv inventories sink call sites from Go syntax and crosses them
// with coverage profiles to list sinks no fuzz replay ever ran. Offline and
// deterministic; it reports gaps, never findings. Design and limits:
// docs/fuzzing/sast-coverage-gap-design.md.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: sinkinv scan|join [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "scan":
		err = runScan(os.Args[2:])
	case "join":
		err = runJoin(os.Args[2:])
	default:
		err = fmt.Errorf("unknown subcommand %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sinkinv:", err)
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

func runScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	root := fs.String("root", ".", "module root")
	_ = fs.Parse(args)
	mod, err := moduleOf(*root)
	if err != nil {
		return err
	}
	rows, err := Scan(*root, mod)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(os.Stdout)
	defer func() { _ = w.Flush() }()
	say(w, "file\tline\tfunc\tclass\treach\tdetail\n")
	for _, r := range rows {
		say(w, "%s\t%d\t%s\t%s\t%s\t%s\n", r.File, r.Line, r.Func, r.Class, yn(r.Reach), r.Detail)
	}
	fmt.Fprintf(os.Stderr, "sinkinv: scan: %d sink rows\n", len(rows))
	return nil
}

func lines(path string) (map[string]bool, error) {
	set := map[string]bool{}
	if path == "" {
		return set, nil
	}
	b, err := os.ReadFile(path) // #nosec G304 -- operator-named input file (CLI flag)
	if err != nil {
		return nil, err
	}
	for l := range strings.SplitSeq(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			set[strings.TrimPrefix(l, "./")] = true
		}
	}
	return set, nil
}

func runJoin(args []string) error {
	fs := flag.NewFlagSet("join", flag.ExitOnError)
	root := fs.String("root", ".", "module root (for the module path)")
	fuzz := fs.String("fuzz", "", "comma-separated fuzz replay text profiles")
	unit := fs.String("unit", "", "comma-separated unit-test text profiles")
	dast := fs.String("dast", "", "optional DAST text profile (see --dast-profile in the script)")
	recent := fs.String("recent", "", "file list: files changed in the recent window")
	adr := fs.String("adr", "", "file list: package dirs named by ADR conformance rows")
	tsv := fs.String("tsv", "", "write all rows here")
	md := fs.String("md", "", "write the top list here")
	top := fs.Int("top", 30, "rows in the Markdown list")
	_ = fs.Parse(args)
	mod, err := moduleOf(*root)
	if err != nil {
		return err
	}
	rows, err := Scan(*root, mod)
	if err != nil {
		return err
	}
	var in Inputs
	if in.Fuzz, err = ReadProfiles(strings.Split(*fuzz, ","), mod); err != nil {
		return err
	}
	if in.Unit, err = ReadProfiles(strings.Split(*unit, ","), mod); err != nil {
		return err
	}
	if *dast != "" {
		if in.DAST, err = ReadProfiles([]string{*dast}, mod); err != nil {
			return err
		}
		if in.DAST == nil {
			in.DAST = Profile{}
		}
	}
	if in.Recent, err = lines(*recent); err != nil {
		return err
	}
	if in.ADRDirs, err = lines(*adr); err != nil {
		return err
	}
	out := Join(rows, in)
	for _, t := range []struct {
		path string
		fn   func(*bufio.Writer)
	}{{*tsv, func(w *bufio.Writer) { WriteTSV(w, out) }}, {*md, func(w *bufio.Writer) { WriteMD(w, out, *top) }}} {
		if t.path == "" {
			continue
		}
		f, err := os.Create(t.path)
		if err != nil {
			return err
		}
		w := bufio.NewWriter(f)
		t.fn(w)
		if err := w.Flush(); err != nil {
			return err
		}
		_ = f.Close()
		fmt.Fprintln(os.Stderr, "sinkinv: wrote", t.path)
	}
	return nil
}
