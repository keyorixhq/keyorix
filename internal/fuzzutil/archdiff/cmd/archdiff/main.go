// Command archdiff replays committed seeds against stateless targets and writes one digest
// per (target, seed), or compares two digest directories produced on different
// architectures. See docs/fuzzing/arch-diff.md.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/archdiff"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/archdiff/probes"
)

const usage = `usage:
  archdiff digest  -out DIR [-root REPO] [-only SUBSTR] [-commit SHA]
  archdiff compare [-strict] DIR_A DIR_B
  archdiff list
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "digest":
		os.Exit(digest(os.Args[2:]))
	case "compare":
		os.Exit(compare(os.Args[2:]))
	case "list":
		for _, p := range probes.All() {
			fmt.Println(p.Target)
		}
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

func digest(args []string) int {
	fs := flag.NewFlagSet("digest", flag.ExitOnError)
	out := fs.String("out", "", "directory to write <target>/<seed-sha256>.digest into (required)")
	root := fs.String("root", ".", "repository root the corpus directories are relative to")
	only := fs.String("only", "", "only targets whose name contains this substring")
	commit := fs.String("commit", "", "commit recorded in every line (default: build info)")
	_ = fs.Parse(args)
	if *out == "" {
		fmt.Fprintln(os.Stderr, "archdiff digest: -out is required")
		return 2
	}
	ps := archdiff.Select(probes.All(), *only)
	if len(ps) == 0 {
		fmt.Fprintf(os.Stderr, "archdiff digest: no target matches %q\n", *only)
		return 2
	}
	abs, err := filepath.Abs(*root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "archdiff digest:", err)
		return 1
	}
	sum, err := archdiff.Digest(ps, abs, *out, archdiff.CurrentContext(*commit), os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "archdiff digest:", err)
		return 1
	}
	for _, s := range sum.Skipped {
		fmt.Fprintln(os.Stderr, "archdiff: skipped corpus file:", s)
	}
	fmt.Printf("archdiff: wrote %d digests for %d targets (%d panicked) to %s\n", sum.Seeds, sum.Targets, sum.Panics, *out)
	return 0
}

// compare exits 0 when every seed matches, 1 when any seed differs or is missing on one side,
// and 2 on a usage or read error. With -strict a context warning (different Go version or
// commit, or two runs on the same GOOS/GOARCH) also exits 1.
func compare(args []string) int {
	fs := flag.NewFlagSet("compare", flag.ExitOnError)
	strict := fs.Bool("strict", false, "treat a context warning as a failure")
	_ = fs.Parse(args)
	if fs.NArg() != 2 {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	a, err := archdiff.ReadDir(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(os.Stderr, "archdiff compare:", err)
		return 2
	}
	b, err := archdiff.ReadDir(fs.Arg(1))
	if err != nil {
		fmt.Fprintln(os.Stderr, "archdiff compare:", err)
		return 2
	}
	if len(a) == 0 || len(b) == 0 {
		fmt.Fprintln(os.Stderr, "archdiff compare: a digest directory holds no digests")
		return 2
	}
	res := archdiff.Compare(a, b)
	res.Print(os.Stdout)
	if res.Differences() || (*strict && len(res.Warnings) > 0) {
		return 1
	}
	return 0
}
