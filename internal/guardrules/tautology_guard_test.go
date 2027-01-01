package guardrules

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// tautologyExempt lists .go files with an intentionally-literal && false or
// || true that a human reviewed and wants kept, with why. Empty until a real
// case needs one; keep it short, like calendarExempt.
var tautologyExempt = map[string]string{}

// TestNoTautologicalBranchGuard (DEAD-BRANCH-1) walks every .go file in the
// repository (all modules, production and test code alike; skipDirs applies)
// for a && / || expression with a literal true or false directly beside the
// operator: `x && false`, `false && x`, `x || true`, `true || x`. Such an
// operand makes the other side of the operator unreachable or redundant by
// construction -- `&& false` always discards the right side and the whole
// expression is always false; `|| true` always makes it true -- which is
// exactly the shape a reviewer cannot miss by reading the condition once
// it's pointed at, yet none of gosec's or Semgrep's default rule packs flag
// it: measured against the oracle-health planted-defect corpus, 81 of 706
// planted regressions used precisely this shape to silence a check (for
// example `if err != nil { ... }` mutated to `if false && err != nil { ... }`,
// or an entry-hash comparison mutated to `... != e.EntryHash && false`), and
// both gosec v2.20.0 and Semgrep 1.190.0 (p/golang + p/security-audit) scored
// 0 on the whole sample (docs/BACKLOG.md, ENG-11, 2027-01-01).
//
// This is not scoped to "looks like an injected bug": a feature flag wired
// to `&& false` for a paused rollout, or a debug bypass left behind as
// `|| true`, is exactly as worth a human's attention, so the guard flags the
// construction itself and lets review decide, rather than guessing intent.
//
// What it does not see: `!true` / `!false`; a named boolean whose value
// happens to be true or false (`cfg.enabled && false` is caught because
// `false` is the literal operand directly beside `&&`; `cfg.enabled &&
// disabledFlag` is not, because nothing here resolves an identifier to its
// value -- this guard parses without type information, the same trade-off
// importName makes elsewhere in this package); and a bare `if false { ... }`
// / `if true { ... }` with no `&&` or `||` at all, which is a different,
// already-vet-covered shape and outside this guard's scope.
//
// It reports through guardrules.Rollout (report-only on pull requests).
func TestNoTautologicalBranchGuard(t *testing.T) {
	g := Rollout(t)
	root := srcpath.RepoRoot()
	files := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		name := d.Name()
		if d.IsDir() {
			if path != root && (skipDirs[name] || strings.HasPrefix(name, ".redproof-")) {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") {
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		if _, ok := tautologyExempt[rel]; ok {
			return nil
		}
		src, rerr := os.ReadFile(path) // #nosec G304 -- walking the repository
		if rerr != nil {
			return rerr
		}
		files++
		for _, v := range tautologyViolations(rel, src) {
			g.Errorf("%s\n\tA literal true/false directly beside && or || makes part of this condition dead or redundant by construction; if that's intentional, name the row in tautologyExempt with why (docs/guard-rollout-contract.md rule 2, DEAD-BRANCH-1).", v)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 1000 {
		g.Fatalf("scanned only %d .go files under %s; the walk stopped seeing the tree", files, root)
	}
	for rel := range tautologyExempt {
		if _, serr := os.Stat(filepath.Join(root, rel)); serr != nil {
			g.Errorf("tautologyExempt lists %s, which does not exist: delete the row", rel)
		}
	}
}

// tautologyViolations returns one "file:line: <source text>" entry per && /
// || expression in src with a literal true or false directly beside the
// operator. It parses without type information, so "true"/"false" are
// matched as the predeclared identifiers by name; a local variable or
// constant that shadows either name is not distinguished and would also be
// flagged (the same trade-off importName makes elsewhere in this package).
func tautologyViolations(rel string, src []byte) []string {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, rel, src, parser.SkipObjectResolution)
	if err != nil {
		return []string{rel + ": does not parse: " + err.Error()}
	}
	var out []string
	ast.Inspect(f, func(n ast.Node) bool {
		be, ok := n.(*ast.BinaryExpr)
		if !ok {
			return true
		}
		var bad bool
		switch be.Op {
		case token.LAND:
			bad = isBoolLit(be.X, "false") || isBoolLit(be.Y, "false")
		case token.LOR:
			bad = isBoolLit(be.X, "true") || isBoolLit(be.Y, "true")
		}
		if bad {
			start := fset.Position(be.Pos()).Offset
			end := fset.Position(be.End()).Offset
			out = append(out, fset.Position(be.Pos()).String()+": "+string(src[start:end]))
		}
		return true
	})
	return out
}

// isBoolLit reports whether e is the bare identifier name ("true" or
// "false"), not a selector or any other qualified form.
func isBoolLit(e ast.Expr, name string) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == name
}

// Red: the exact two shapes the oracle-health corpus used (bv-signature-ignored,
// auditverify-entry-hash-unchecked) and || true on the right. Green: two named
// booleans with neither a literal, a bare if-false/if-true with no && or ||
// (outside this guard's scope), and plain true/false returns with nothing
// beside them.
func TestTautologyDetector_Calibration(t *testing.T) {
	red1 := tautologyViolations("red1.go", []byte(`package p

func f(err error) error {
	if false && err != nil {
		return err
	}
	return nil
}
`))
	if len(red1) != 1 {
		t.Fatalf("err != nil guarded by && false must be red, got %d", len(red1))
	}

	red2 := tautologyViolations("red2.go", []byte(`package p

func f(a, b int) bool {
	return a == b || true
}
`))
	if len(red2) != 1 {
		t.Fatalf("|| true must be red, got %d", len(red2))
	}

	red3 := tautologyViolations("red3.go", []byte(`package p

func f(h1, h2 string) bool {
	return h1 != h2 && false
}
`))
	if len(red3) != 1 {
		t.Fatalf("&& false on the right must be red, got %d", len(red3))
	}

	if v := tautologyViolations("green1.go", []byte(`package p

func f() bool {
	return true
}

func g(ok bool) bool {
	if ok {
		return false
	}
	return true
}
`)); len(v) != 0 {
		t.Fatalf("plain true/false literals with no && or || beside them must be green, got %v", v)
	}

	if v := tautologyViolations("green2.go", []byte(`package p

func f(debugMode, otherFlag bool) bool {
	return debugMode && otherFlag
}
`)); len(v) != 0 {
		t.Fatalf("two named booleans, neither a literal, must be green, got %v", v)
	}

	if v := tautologyViolations("green3.go", []byte(`package p

func f() bool {
	if false {
		return true
	}
	return false
}
`)); len(v) != 0 {
		t.Fatalf("a bare if-false with no && / || is outside this guard's scope, got %v", v)
	}
}
