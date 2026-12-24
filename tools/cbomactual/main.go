// Command cbomactual lists every reference to a cryptographic primitive in
// the non-test code of a module (go/packages + go/types), normalises the names
// to the CBOM vocabulary and compares them with what the crypto inventory
// declares. Offline and deterministic. Design, vocabulary and limits:
// docs/fuzzing/crypto-declared-actual.md.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"
)

func main() {
	root := flag.String("root", ".", "module root")
	declDir := flag.String("declared", "internal/cryptoinventory", "package dir (relative to root) whose Algorithm fields declare the inventory")
	extra := flag.String("extra", "tools/cbomactual/declared-extra.tsv", "published-doc declarations (token, source doc, note)")
	allow := flag.String("allow", "tools/cbomactual/weak-allow.d", "weak-primitive allow fragments, one *.tsv per source file (file, func, token, reason)")
	listRefs := flag.Bool("refs", false, "also print every reference")
	strict := flag.Bool("strict", false, "exit 1 on UNDECLARED, UNLISTED-WEAK, STALE-ALLOW, UNMAPPED or a package load error")
	flag.Parse()
	abs, err := filepath.Abs(*root)
	if err != nil {
		fatal(err)
	}
	refs, unm, npkg, loadErrs, err := Load(abs)
	if err != nil {
		fatal(err)
	}
	declared, err := Declared(filepath.Join(abs, *declDir))
	if err != nil {
		fatal(err)
	}
	ex, err := optional(ReadExtra, filepath.Join(abs, *extra))
	if err != nil {
		fatal(err)
	}
	al, err := optional(ReadAllow, filepath.Join(abs, *allow))
	if err != nil {
		fatal(err)
	}
	res := Evaluate(refs, declared, ex, al)
	report(res, refs, unm, npkg, loadErrs, *listRefs)
	if *strict && strictFails(res, len(unm), loadErrs) {
		os.Exit(1)
	}
}

// strictFails reports whether -strict exits 1. A load error counts: a package
// that fails to type-check can hide references. So does an UNMAPPED reference,
// a crypto reference the tool cannot classify: it could be weak.
func strictFails(res Result, unmapped, loadErrs int) bool {
	return len(res.Undeclared) > 0 || len(res.UnlistedWeak) > 0 || len(res.StaleAllow) > 0 || unmapped > 0 || loadErrs > 0
}

func optional[T any](f func(string) ([]T, error), p string) ([]T, error) {
	if _, err := os.Stat(p); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "cbomactual: skipping %s: %v\n", p, err)
		return nil, nil
	}
	return f(p)
}

func fatal(err error) {
	_, _ = fmt.Fprintln(os.Stderr, "cbomactual:", err)
	os.Exit(2)
}

func report(res Result, refs []Ref, unm []Unmapped, npkg, loadErrs int, listRefs bool) {
	w := os.Stdout
	_, _ = fmt.Fprintf(w, "# packages=%d load-errors=%d refs=%d unmapped=%d\n", npkg, loadErrs, len(refs), len(unm))
	_, _ = fmt.Fprintf(w, "# declared tokens: %s\n", strings.Join(res.DeclaredTokens, " "))
	if listRefs {
		_, _ = fmt.Fprintln(w, "## REFS (file:line func symbol tokens scope)")
		for _, r := range refs {
			_, _ = fmt.Fprintf(w, "REF\t%s:%d\t%s\t%s\t%s\t%s\n", r.File, r.Line, r.Func, r.Symbol, strings.Join(r.Tokens, "+"), r.Scope)
		}
	}
	_, _ = fmt.Fprintln(w, "## ACTUAL (token, reference count)")
	for _, t := range sortedKeys(res.ActualTokens) {
		_, _ = fmt.Fprintf(w, "ACTUAL\t%s\t%d\n", t, res.ActualTokens[t])
	}
	section := func(name string, m map[string][]Ref) {
		_, _ = fmt.Fprintf(w, "## %s (%d tokens)\n", name, len(m))
		for _, t := range sortedRefKeys(m) {
			_, _ = fmt.Fprintf(w, "%s\t%s\t%d refs\t%s\n", name, t, len(m[t]), sites(m[t]))
		}
	}
	section("UNDECLARED", res.Undeclared)
	section("UNDECLARED-TOOLING", res.UndeclaredTool)
	_, _ = fmt.Fprintf(w, "## UNLISTED-WEAK (%d)\n", len(res.UnlistedWeak))
	for _, r := range res.UnlistedWeak {
		_, _ = fmt.Fprintf(w, "UNLISTED-WEAK\t%s\t%s:%d\t%s\t%s\t%s\n", r.Weak[0], r.File, r.Line, r.Func, r.Symbol, r.Scope)
	}
	_, _ = fmt.Fprintf(w, "## ALLOWED-WEAK (%d)\n", len(res.AllowedWeak))
	for _, a := range res.AllowedWeak {
		_, _ = fmt.Fprintf(w, "ALLOWED-WEAK\t%s\t%s:%d\t%s\t%s\n", a.Token, a.File, a.Line, a.Func, a.Reason)
	}
	_, _ = fmt.Fprintf(w, "## STALE-ALLOW (%d)\n", len(res.StaleAllow))
	for _, a := range res.StaleAllow {
		_, _ = fmt.Fprintf(w, "STALE-ALLOW\t%s\t%s\t%s\n", a.File, a.Func, a.Token)
	}
	_, _ = fmt.Fprintf(w, "## UNMAPPED (%d crypto-package references the table does not classify)\n", len(unm))
	seen := map[string]bool{}
	for _, u := range unm {
		k := u.Symbol
		if !seen[k] {
			seen[k] = true
			_, _ = fmt.Fprintf(w, "UNMAPPED\t%s\t%s\t%s\n", u.Symbol, u.File, u.Func)
		}
	}
}

func sites(rs []Ref) string {
	m := map[string]bool{}
	for _, r := range rs {
		m[r.File+" "+r.Func] = true
	}
	var s []string
	for k := range m {
		s = append(s, k)
	}
	sort.Strings(s)
	if len(s) > 6 {
		s = append(s[:6], fmt.Sprintf("... +%d more", len(s)-6))
	}
	return strings.Join(s, "; ")
}

func sortedKeys(m map[string]int) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}

func sortedRefKeys(m map[string][]Ref) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}

// Load type-checks every package of the module at abs and returns the crypto
// references of its non-test files, the unclassified ones, the package count
// and the number of package load errors (a module missing from the cache makes
// this non-zero; references into it are then resolved by import path only).
func Load(abs string) (refs []Ref, unm []Unmapped, npkg, loadErrs int, err error) {
	cfg := &packages.Config{Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles | packages.NeedSyntax | packages.NeedTypes | packages.NeedTypesInfo | packages.NeedImports, Dir: abs}
	pkgs, err := packages.Load(cfg, "./...")
	if err != nil {
		return nil, nil, 0, 0, err
	}
	for _, p := range pkgs {
		loadErrs += len(p.Errors)
	}
	refs, unm = ScanPackages(pkgs, abs)
	return refs, unm, len(pkgs), loadErrs, nil
}
