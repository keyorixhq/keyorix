package handlers

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

// errTextMatchBaseline holds one row per handler-family file that still classifies a
// core error by a substring of its text, with the number of such calls today. The
// count may only go down (HANDLER-ERRTEXT-MATCH-1).
const errTextMatchBaseline = "testdata/errtext_match_baseline.tsv"

// TestNoNewErrorTextClassification is the ratchet for
// INV-HTTP-classify-errors-by-sentinel-not-text: a handler-family file may not add a
// substring/prefix test over an error's text beyond its baseline row, and a file whose
// count fell must lower its row in the same change. A text match both mis-answers a
// translated refusal and, where the matched text is then sent to the client, reflects
// whatever a lower layer wrapped into it (an IdP error body, a driver error: the
// SSO-callback and schedule allowlists fixed alongside this guard). Use errors.Is on
// a core/storage sentinel, or an exact comparison with a whole core message.
//
// What it counts (countErrTextMatches): calls to strings.Contains, ContainsAny,
// ContainsRune, HasPrefix, HasSuffix, Index, IndexAny, LastIndex and Count whose
// first argument is an error text: a zero-argument .Error() call, an identifier named
// msg, or an identifier assigned in the same function from an expression containing a
// .Error() call, each possibly wrapped in strings.ToLower/ToUpper/TrimSpace. What it
// does not see: regexp or bytes matching, text passed to a helper whose parameter has
// another name, a match in a test file, and exact comparisons (err.Error() == "...",
// switch on the whole text), which are allowed on purpose.
func TestNoNewErrorTextClassification(t *testing.T) {
	g := guardrules.Rollout(t)
	counts := map[string]int{}
	var sites []string
	for _, path := range handlerFamilyGoFiles(t) {
		src, err := os.ReadFile(path) // #nosec G304 -- this package's own source
		if err != nil {
			t.Fatal(err)
		}
		n, s, err := countErrTextMatches(path, src)
		if err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			counts[path] = n
			sites = append(sites, s...)
		}
	}
	if len(sites) < 50 {
		t.Fatalf("found only %d error-text matches: the scan is not seeing the handlers", len(sites))
	}
	baseline, err := readErrTextMatchBaseline(errTextMatchBaseline)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range errTextMatchRatchet(counts, baseline) {
		g.Error(p)
	}
	if g.Failed() {
		t.Logf("current counts (for %s):\n%s", errTextMatchBaseline, formatErrTextMatchBaseline(counts))
	}
}

// TestErrTextMatchRatchetCalibration: the scan finds every recognised shape in a
// planted fixture and nothing else, and the ratchet fails on a new site, on a count
// that fell without its row, and on a stale row, while passing at the baseline.
func TestErrTextMatchRatchetCalibration(t *testing.T) {
	const fixture = "testdata/errtextmatch/planted.go.txt"
	src, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	n, sites, err := countErrTextMatches(fixture, src)
	if err != nil {
		t.Fatal(err)
	}
	if want := 6; n != want {
		t.Fatalf("planted fixture: counted %d matches, want %d:\n%s", n, want, strings.Join(sites, "\n"))
	}
	for _, s := range sites {
		if !strings.Contains(s, "PLANTED") {
			t.Errorf("counted a site that is not planted: %s", s)
		}
	}

	baseline := map[string]int{"file-a": 2, "file-b": 1}
	if p := errTextMatchRatchet(map[string]int{"file-a": 2, "file-b": 1}, baseline); len(p) != 0 {
		t.Errorf("at the baseline the ratchet must pass, got %v", p)
	}
	for name, counts := range map[string]map[string]int{
		"a new site in a listed file": {"file-a": 3, "file-b": 1},
		"a new file":                  {"file-a": 2, "file-b": 1, "file-c": 1},
		"a count that fell":           {"file-a": 1, "file-b": 1},
		"a stale row":                 {"file-a": 2},
	} {
		if p := errTextMatchRatchet(counts, baseline); len(p) != 1 {
			t.Errorf("%s: want exactly one problem, got %v", name, p)
		}
	}
}

// errTextMatchRatchet compares per-file counts with the baseline.
func errTextMatchRatchet(counts, baseline map[string]int) []string {
	var problems []string
	files := map[string]bool{}
	for f := range counts {
		files[f] = true
	}
	for f := range baseline {
		files[f] = true
	}
	names := make([]string, 0, len(files))
	for f := range files {
		names = append(names, f)
	}
	sort.Strings(names)
	for _, f := range names {
		got, base := counts[f], baseline[f]
		switch {
		case got > base:
			problems = append(problems, fmt.Sprintf("%s: %d error-text matches, baseline %d: classify the new one with errors.Is on a sentinel (or compare the whole core message), not strings.Contains on the text", f, got, base))
		case got < base && got == 0:
			problems = append(problems, fmt.Sprintf("%s: no error-text matches left: delete its row from %s", f, errTextMatchBaseline))
		case got < base:
			problems = append(problems, fmt.Sprintf("%s: %d error-text matches, baseline %d: lower its row in %s to %d", f, got, base, errTextMatchBaseline, got))
		}
	}
	return problems
}

func readErrTextMatchBaseline(path string) (map[string]int, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- fixed testdata path
	if err != nil {
		return nil, err
	}
	out := map[string]int{}
	for i, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 2 {
			return nil, fmt.Errorf("%s:%d: want 2 tab-separated columns (file, count)", path, i+1)
		}
		n, err := strconv.Atoi(f[1])
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("%s:%d: count %q must be a positive integer", path, i+1, f[1])
		}
		if _, dup := out[f[0]]; dup {
			return nil, fmt.Errorf("%s:%d: duplicate row for %s", path, i+1, f[0])
		}
		out[f[0]] = n
	}
	return out, nil
}

func formatErrTextMatchBaseline(counts map[string]int) string {
	names := make([]string, 0, len(counts))
	for f := range counts {
		names = append(names, f)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, f := range names {
		fmt.Fprintf(&b, "%s\t%d\n", f, counts[f])
	}
	return b.String()
}

var errTextMatchFuncs = map[string]bool{
	"Contains": true, "ContainsAny": true, "ContainsRune": true, "HasPrefix": true, "HasSuffix": true,
	"Index": true, "IndexAny": true, "LastIndex": true, "Count": true,
}

// countErrTextMatches returns the number of error-text matches in one file and a
// "path:line" description of each.
func countErrTextMatches(path string, src []byte) (int, []string, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, src, 0)
	if err != nil {
		return 0, nil, err
	}
	var sites []string
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		derived := errTextIdents(fn.Body)
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 || !isStringsCall(call, errTextMatchFuncs) {
				return true
			}
			if isErrTextExpr(call.Args[0], derived) {
				pos := fset.Position(call.Pos())
				sites = append(sites, fmt.Sprintf("%s:%d: %s", path, pos.Line, strings.TrimSpace(sourceLine(src, pos.Line))))
			}
			return true
		})
	}
	return len(sites), sites, nil
}

// errTextIdents: identifiers assigned in body from an expression containing a
// zero-argument .Error() call.
func errTextIdents(body *ast.BlockStmt) map[string]bool {
	out := map[string]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for i, lhs := range as.Lhs {
			id, ok := lhs.(*ast.Ident)
			if !ok || id.Name == "_" {
				continue
			}
			rhs := as.Rhs[0]
			if len(as.Rhs) == len(as.Lhs) {
				rhs = as.Rhs[i]
			}
			if containsErrorCall(rhs) {
				out[id.Name] = true
			}
		}
		return true
	})
	return out
}

func containsErrorCall(e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok && isErrorTextCall(c) {
			found = true
		}
		return !found
	})
	return found
}

func isErrTextExpr(e ast.Expr, derived map[string]bool) bool {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name == "msg" || derived[x.Name]
	case *ast.CallExpr:
		if isErrorTextCall(x) {
			return true
		}
		if isStringsCall(x, map[string]bool{"ToLower": true, "ToUpper": true, "TrimSpace": true}) && len(x.Args) == 1 {
			return isErrTextExpr(x.Args[0], derived)
		}
	case *ast.ParenExpr:
		return isErrTextExpr(x.X, derived)
	}
	return false
}

func isStringsCall(call *ast.CallExpr, names map[string]bool) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "strings" && names[sel.Sel.Name]
}
