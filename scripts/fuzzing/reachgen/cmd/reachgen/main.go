// Command reachgen enumerates the exported third-party functions Keyorix code
// actually calls with attacker/operator-influenced arguments, ranks the
// UNCOVERED ones, and emits first-draft fuzz harness skeletons for the
// top-ranked fuzzable leads.
//
// It is offline and read-only. Output:
//
//	reachgen -patterns ./... -top 40 -md ranked.md -out /tmp/drafts
//
// -md writes the ranked markdown table (Phase 0 deliverable). -out writes one
// draft harness .txt per fuzzable uncovered lead (reviewed and red-proofed by
// hand before trust — a lead generator, not a gate).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/keyorixhq/keyorix/scripts/fuzzing/reachgen"
)

func main() {
	var (
		patterns       = flag.String("patterns", "./...", "comma-separated go/packages load patterns")
		dir            = flag.String("dir", ".", "module directory to scan")
		top            = flag.Int("top", 40, "how many ranked uncovered entries to print")
		mdPath         = flag.String("md", "", "write ranked markdown table here (default: stdout)")
		outDir         = flag.String("out", "", "if set, emit draft harness skeletons here")
		jsonPath       = flag.String("json", "", "if set, write every scanned entry (covered and uncovered, trusted and untrusted) as JSON here, for a downstream reconciler (e.g. a shared target model); -md/-out filtering does not apply to this output")
		coverDir       = flag.String("coverroot", ".", "root to scan for existing Fuzz test files")
		includeCovered = flag.Bool("include-covered", false, "include already-covered entries in the table")
	)
	flag.Parse()

	modulePrefix, err := modulePath(*dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "reachgen: cannot read module path:", err)
		os.Exit(1)
	}

	cfg := reachgen.Config{
		ModulePrefix: modulePrefix,
		Patterns:     splitComma(*patterns),
		Dir:          *dir,
		Env:          os.Environ(),
	}
	res, err := reachgen.Scan(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "reachgen: scan failed:", err)
		os.Exit(1)
	}

	cover := buildCoverage(*coverDir)
	reachgen.MarkCovered(res.Entries, cover)

	// Filter to untrusted-reachable entries.
	var untrusted []reachgen.Entry
	for _, e := range res.Entries {
		if e.UntrustedSites() == 0 {
			continue
		}
		if e.Covered && !*includeCovered {
			continue
		}
		untrusted = append(untrusted, e)
	}

	if len(res.SkippedTestSupport) > 0 {
		fmt.Fprintf(os.Stderr, "reachgen: skipped %d test-support package(s) (non-test files import testing/testify): %s\n",
			len(res.SkippedTestSupport), strings.Join(res.SkippedTestSupport, ", "))
	}

	if *jsonPath != "" {
		if err := writeJSON(*jsonPath, res); err != nil {
			fmt.Fprintln(os.Stderr, "reachgen: write json:", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "reachgen: wrote %s (%d entries, %d untrusted-and-uncovered, %d load diagnostics)\n",
			*jsonPath, len(res.Entries), len(untrusted), len(res.LoadErrors))
	}

	md := renderMarkdown(untrusted, *top, len(res.Entries), res.LoadErrors)
	if *mdPath != "" {
		if err := os.WriteFile(*mdPath, []byte(md), 0o644); err != nil { // #nosec G306 -- generated report, not a secret
			fmt.Fprintln(os.Stderr, "reachgen: write md:", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "reachgen: wrote %s (%d untrusted entries, %d load diagnostics)\n", *mdPath, len(untrusted), len(res.LoadErrors))
	} else {
		fmt.Print(md)
	}

	if *outDir != "" {
		n := emitDrafts(untrusted, *outDir, *top)
		fmt.Fprintf(os.Stderr, "reachgen: emitted %d draft skeleton(s) to %s\n", n, *outDir)
	}
}

// jsonCallSite and jsonEntry are the -json output shapes. reachgen.Entry and
// reachgen.CallSite have no json tags (the package is a library, not a wire
// format) and ProvAgg is keyed by a non-string-literal type under the hood
// (reachgen.Provenance, itself a string, but map[Provenance]int marshals fine
// today -- this type exists so that stays true even if Provenance ever
// becomes a non-string type, and so field names are stable API, not
// incidental to reachgen.Entry's internal layout).
type jsonCallSite struct {
	Pkg       string   `json:"pkg"`
	File      string   `json:"file"`
	Line      int      `json:"line"`
	Func      string   `json:"func"`
	Prov      []string `json:"provenance"`
	Untrusted bool     `json:"untrusted"`
}

type jsonEntry struct {
	Module          string         `json:"module"`
	Pkg             string         `json:"pkg"`
	Func            string         `json:"func"`
	Sig             string         `json:"sig"`
	Params          []string       `json:"params"`
	Fuzzable        bool           `json:"fuzzable"`
	IsMethod        bool           `json:"is_method"`
	Covered         bool           `json:"covered"`
	Sites           []jsonCallSite `json:"sites"`
	UntrustedSites  int            `json:"untrusted_sites"`
	ProvenanceCount map[string]int `json:"provenance_count"`
}

type jsonResult struct {
	Entries    []jsonEntry `json:"entries"`
	LoadErrors []string    `json:"load_errors,omitempty"`
}

func writeJSON(path string, res *reachgen.Result) error {
	out := jsonResult{LoadErrors: res.LoadErrors}
	for _, e := range res.Entries {
		je := jsonEntry{
			Module:          e.Module,
			Pkg:             e.Pkg,
			Func:            e.Func,
			Sig:             e.Sig,
			Params:          e.Params,
			Fuzzable:        e.Fuzzable,
			IsMethod:        e.IsMethod,
			Covered:         e.Covered,
			UntrustedSites:  e.UntrustedSites(),
			ProvenanceCount: map[string]int{},
		}
		for p, n := range e.ProvAgg {
			je.ProvenanceCount[string(p)] = n
		}
		for _, s := range e.Sites {
			var provs []string
			for _, p := range s.Prov {
				provs = append(provs, string(p))
			}
			je.Sites = append(je.Sites, jsonCallSite{
				Pkg: s.Pkg, File: s.File, Line: s.Line, Func: s.Func,
				Prov: provs, Untrusted: s.Untrusted(),
			})
		}
		out.Entries = append(out.Entries, je)
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644) // #nosec G306 -- generated report, not a secret
}

func splitComma(s string) []string {
	var out []string
	for p := range strings.SplitSeq(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func modulePath(dir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, "go.mod")) // #nosec G304 -- developer tool reads the scanned module go.mod
	if err != nil {
		return "", err
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		line = strings.TrimSpace(line)
		if after, ok := strings.CutPrefix(line, "module "); ok {
			return strings.TrimSpace(after), nil
		}
	}
	return "", fmt.Errorf("no module line in go.mod")
}

// buildCoverage walks *_test.go files that declare a FuzzXxx and records, per
// imported third-party package, the lower-cased identifier tokens that appear
// in the file. A loose hint, re-checked by hand (see reachgen doc).
func buildCoverage(root string) map[string]map[string]bool {
	cover := map[string]map[string]bool{}
	fset := token.NewFileSet()
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "testdata" || base == "vendor" || base == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return nil
		}
		hasFuzz := false
		for _, decl := range f.Decls {
			if fd, ok := decl.(*ast.FuncDecl); ok && strings.HasPrefix(fd.Name.Name, "Fuzz") {
				hasFuzz = true
				break
			}
		}
		if !hasFuzz {
			return nil
		}
		// Imports (strip quotes/alias).
		imports := map[string]bool{}
		for _, imp := range f.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			imports[p] = true
		}
		// Tokens.
		toks := map[string]bool{}
		ast.Inspect(f, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				toks[strings.ToLower(id.Name)] = true
			}
			return true
		})
		for p := range imports {
			m := cover[p]
			if m == nil {
				m = map[string]bool{}
				cover[p] = m
			}
			for t := range toks {
				m[t] = true
			}
		}
		return nil
	})
	return cover
}

func renderMarkdown(entries []reachgen.Entry, top, totalEntries int, loadErrs []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# reachgen — third-party entry points Keyorix actually calls on untrusted input\n\n")
	fmt.Fprintf(&b, "Total distinct third-party exported funcs called: %d. ", totalEntries)
	fmt.Fprintf(&b, "Shown: top %d UNCOVERED entries with at least one untrusted-provenance call site.\n\n", min(top, len(entries)))
	fmt.Fprintf(&b, "| # | Module | Package | Function | Sites | Untrusted | Provenance | Fuzzable |\n")
	fmt.Fprintf(&b, "|---|--------|---------|----------|------:|----------:|------------|:--------:|\n")
	n := min(top, len(entries))
	for i := range n {
		e := entries[i]
		fz := "no"
		if e.Fuzzable {
			fz = "yes"
		}
		fmt.Fprintf(&b, "| %d | %s | %s | `%s%s` | %d | %d | %s | %s |\n",
			i+1, e.Module, shortPkg(e.Pkg, e.Module), e.Func, e.Sig,
			len(e.Sites), e.UntrustedSites(), provString(e.ProvAgg), fz)
	}
	if len(loadErrs) > 0 {
		fmt.Fprintf(&b, "\n_%d package load diagnostic(s) (offline/partial build); counts are a floor, not a ceiling._\n", len(loadErrs))
	}
	return b.String()
}

func shortPkg(pkg, mod string) string {
	if mod != "" && strings.HasPrefix(pkg, mod) {
		rest := strings.TrimPrefix(pkg, mod)
		if rest == "" {
			return "·"
		}
		return strings.TrimPrefix(rest, "/")
	}
	return pkg
}

func provString(agg map[reachgen.Provenance]int) string {
	order := []reachgen.Provenance{reachgen.ProvRequest, reachgen.ProvUpload, reachgen.ProvConfig, reachgen.ProvBackend}
	var parts []string
	for _, p := range order {
		if agg[p] > 0 {
			parts = append(parts, fmt.Sprintf("%s×%d", p, agg[p]))
		}
	}
	if len(parts) == 0 {
		return "—"
	}
	return strings.Join(parts, ", ")
}

// emitDrafts writes a reviewable harness skeleton per fuzzable entry.
func emitDrafts(entries []reachgen.Entry, outDir string, top int) int {
	if err := os.MkdirAll(outDir, 0o755); err != nil { // #nosec G301 -- generated draft directory for a developer tool, not a secret
		fmt.Fprintln(os.Stderr, "reachgen: mkdir out:", err)
		return 0
	}
	n := 0
	sort.SliceStable(entries, func(i, j int) bool {
		return entries[i].UntrustedSites() > entries[j].UntrustedSites()
	})
	for _, e := range entries {
		if n >= top {
			break
		}
		if !e.Fuzzable {
			continue
		}
		name := draftName(e)
		path := filepath.Join(outDir, name+".txt")
		if err := os.WriteFile(path, []byte(draftSource(e, name)), 0o644); err != nil { // #nosec G306 -- generated draft, not a secret
			continue
		}
		n++
	}
	return n
}

func draftName(e reachgen.Entry) string {
	base := e.Func
	base = strings.ReplaceAll(base, ".", "_")
	return "Fuzz" + base
}

func draftSource(e reachgen.Entry, name string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "// DRAFT fuzz harness skeleton — reachgen lead, NOT trusted until red-proofed.\n")
	fmt.Fprintf(&b, "//\n")
	fmt.Fprintf(&b, "// Third-party entry point: %s.%s%s\n", e.Pkg, e.Func, e.Sig)
	fmt.Fprintf(&b, "// Module:   %s\n", e.Module)
	fmt.Fprintf(&b, "// Call sites in Keyorix (%d, %d untrusted):\n", len(e.Sites), e.UntrustedSites())
	shown := 0
	for _, s := range e.Sites {
		if shown >= 6 {
			fmt.Fprintf(&b, "//   ... and %d more\n", len(e.Sites)-shown)
			break
		}
		fmt.Fprintf(&b, "//   %s/%s:%d in %s  prov=%v\n", s.Pkg, s.File, s.Line, s.Func, s.Prov)
		shown++
	}
	fmt.Fprintf(&b, "//\n")
	fmt.Fprintf(&b, "// Param kinds: %v\n", e.Params)
	fmt.Fprintf(&b, "// TODO(reviewer): choose a SOUND oracle (round-trip / differential / bounded-work),\n")
	fmt.Fprintf(&b, "// NOT panic-only. State what it does NOT verify. Red-proof it. Then rename to\n")
	fmt.Fprintf(&b, "// <pkg>_%s_test.go in the target package and add a targets.d/ conf.\n", strings.ToLower(name))
	fmt.Fprintf(&b, "\npackage DRAFT\n\n")
	fmt.Fprintf(&b, "import (\n\t\"testing\"\n\n\t\"%s\"\n)\n\n", e.Pkg)
	fmt.Fprintf(&b, "func %s(f *testing.F) {\n", name)
	fmt.Fprintf(&b, "\tf.Fuzz(func(t *testing.T, data []byte) {\n")
	fmt.Fprintf(&b, "\t\t// Synthesise %s from `data`, call %s, assert the chosen oracle.\n", e.Sig, e.Func)
	fmt.Fprintf(&b, "\t\t_ = data\n")
	fmt.Fprintf(&b, "\t})\n}\n")
	return b.String()
}
