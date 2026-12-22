// Command statevocab lists the enum-like types of the root module (a named
// integer or string type with at least three constants in one const block),
// the struct fields and variables that hold them, and every site that stores a
// value into one, with the enclosing function and, when it is a simple `if` or
// `case` on the same target, the guard.
//
// It is a comparison aid, not a verdict: a row never asserts a defect. The
// output is JSON plus a Markdown digest, deterministic (sorted, no clock, no
// absolute paths) and digest-only (names and file:line, never code bodies).
//
// What the scan does not see: stores through reflection, gorm Updates maps,
// SQL, function arguments and return values, stores into slices or maps, and
// code under _test.go files or marked generated.
//
// Usage (from the repository root):
//
//	go run ./scripts/fuzzing/statevocab -json out.json -md out.md
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("statevocab", flag.ContinueOnError)
	fs.SetOutput(errw)
	root := fs.String("root", ".", "root module directory")
	pats := fs.String("packages", "./...", "comma-separated go list patterns")
	jsonOut := fs.String("json", "", "write the JSON scan to this file")
	mdOut := fs.String("md", "", "write the Markdown digest to this file")
	classesTSV := fs.String("classes", "", "classification TSV (docs/fuzzing/statevocab-classes.tsv); needs -doc")
	outDoc := fs.String("out-doc", "", "write the generated report (docs/fuzzing/statevocab.md) to this file")
	checkDoc := fs.String("check-doc", "", "fail when this generated report differs from a fresh render")
	docTSV := fs.String("doc", "", "comparison TSV of ADR/model states (docs/fuzzing/statevocab-adr-states.tsv)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	_, _ = fmt.Fprintln(errw, "statevocab: loading and type-checking packages (can take a minute on the full module)")
	res, err := Scan(Config{Dir: *root, Patterns: strings.Split(*pats, ",")})
	if err != nil {
		_, _ = fmt.Fprintln(errw, "statevocab:", err)
		return 1
	}
	_, _ = fmt.Fprintf(errw, "statevocab: %d enum-like types, %d state variables, %d sites, %d load errors\n",
		len(res.Types), len(res.StateVars), len(res.Sites), len(res.LoadErrors))

	if *docTSV != "" {
		rows, err := ReadDoc(*docTSV)
		if err != nil {
			_, _ = fmt.Fprintln(errw, "statevocab:", err)
			return 1
		}
		res.Comparison = Compare(res, rows)
	}
	if *classesTSV != "" {
		if *docTSV == "" {
			_, _ = fmt.Fprintln(errw, "statevocab: -classes needs -doc")
			return 2
		}
		classes, err := ReadClasses(*classesTSV)
		if err != nil {
			_, _ = fmt.Fprintln(errw, "statevocab:", err)
			return 1
		}
		if errs := CheckClasses(res.Comparison, classes); len(errs) > 0 {
			for _, e := range errs {
				_, _ = fmt.Fprintln(errw, "statevocab:", e)
			}
			return 1
		}
		text := Render(res, res.Comparison, classes)
		if *outDoc != "" {
			// #nosec G306 -- generated report, not a secret
			if err := os.WriteFile(*outDoc, []byte(text), 0o644); err != nil {
				_, _ = fmt.Fprintln(errw, "statevocab:", err)
				return 1
			}
			_, _ = fmt.Fprintln(errw, "statevocab: wrote", *outDoc)
		}
		if *checkDoc != "" {
			have, err := os.ReadFile(*checkDoc)
			if err != nil || string(have) != text {
				_, _ = fmt.Fprintln(errw, "statevocab:", *checkDoc, "is stale; regenerate it with -out-doc")
				return 1
			}
		}
	}
	var md strings.Builder
	writeMarkdown(res, &md)
	if *jsonOut != "" {
		b, err := writeJSON(res)
		if err != nil {
			_, _ = fmt.Fprintln(errw, "statevocab:", err)
			return 1
		}
		// #nosec G306 -- generated report, not a secret
		if err := os.WriteFile(*jsonOut, b, 0o644); err != nil {
			_, _ = fmt.Fprintln(errw, "statevocab:", err)
			return 1
		}
		_, _ = fmt.Fprintln(errw, "statevocab: wrote", *jsonOut)
	}
	if *mdOut != "" {
		// #nosec G306 -- generated report, not a secret
		if err := os.WriteFile(*mdOut, []byte(md.String()), 0o644); err != nil {
			_, _ = fmt.Fprintln(errw, "statevocab:", err)
			return 1
		}
		_, _ = fmt.Fprintln(errw, "statevocab: wrote", *mdOut)
	}
	if *jsonOut == "" && *mdOut == "" && *outDoc == "" {
		_, _ = fmt.Fprint(out, md.String())
	}
	return 0
}
