package guards

// recovered_value_one_line_guard_test.go — SEC-LOG-PANIC-1 (#5324),
// INV-CORE-recovered-value-one-line.
//
// A recovered panic value can carry text from outside the process. Logged or wrapped
// with a bare %v/%s/%+v, a newline in it starts a log line of its own, including a
// forged "SECURITY:" one. Every use of a recover() result in the core family is either a
// nil test, a re-panic, or goes through panicText (besteffort.OneLine), which prints it
// as one quoted line.
//
// Report-only on its first day (docs/guard-rollout-contract.md rule 2):
// docs/guard-rollout.d/TestRecoveredValueIsRenderedOnOneLine.tsv exists. The red proof
// is TestRecoveredValueGuard_FlagsRawUses, which runs the same scan over an inline bad
// fixture and does not go through Rollout; its good twin must stay clean.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strconv"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

// recoveredValueViolations parses src (nil: read path) and returns "file:line: reason"
// for every use of a recover() result other than `X != nil`, `X == nil`, panic(X),
// panicText(X) or besteffort.OneLine(X), and the number of recover() results it saw.
//
// A recover() result is the variable of `X := recover()`, `X = recover()` or
// `var X = recover()`; a recover() used directly as an operand is checked in place.
// The scope of X is the statement that introduced it: the enclosing if, switch or
// block. A shadowing X of the same name inside that scope is treated as the same
// variable, which can only over-report.
//
// Blind spots: a recover() whose result is stored in a struct field or returned is
// reported (it escapes the scan), and a value laundered through a second variable
// (`s := fmt.Sprint(X)`) is reported at the Sprint, not followed.
func recoveredValueViolations(t testing.TB, path string, src any) (violations []string, seen int) {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, src, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	report := func(pos token.Pos, why string) {
		violations = append(violations, fset.Position(pos).String()+": "+why)
	}

	// parents: every node's parent, so a use can be judged by what it is an operand of.
	parents := map[ast.Node]ast.Node{}
	var stack []ast.Node
	ast.Inspect(f, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		if len(stack) > 0 {
			parents[n] = stack[len(stack)-1]
		}
		stack = append(stack, n)
		return true
	})

	isRecoverCall := func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 0 {
			return false
		}
		id, ok := call.Fun.(*ast.Ident)
		return ok && id.Name == "recover"
	}
	// allowedOperand: n is an argument of panic/panicText/besteffort.OneLine, or an
	// operand of a comparison with nil.
	allowedOperand := func(n ast.Node) bool {
		switch p := parents[n].(type) {
		case *ast.CallExpr:
			switch fn := p.Fun.(type) {
			case *ast.Ident:
				return fn.Name == "panic" || fn.Name == "panicText"
			case *ast.SelectorExpr:
				x, ok := fn.X.(*ast.Ident)
				return ok && x.Name == "besteffort" && fn.Sel.Name == "OneLine"
			}
		case *ast.BinaryExpr:
			if p.Op != token.NEQ && p.Op != token.EQL {
				return false
			}
			other := p.X
			if other == n {
				other = p.Y
			}
			id, ok := other.(*ast.Ident)
			return ok && id.Name == "nil"
		}
		return false
	}

	// tracked: variable name -> the node whose subtree is its scope.
	type tracked struct {
		name  string
		scope ast.Node
		def   *ast.Ident
	}
	var vars []tracked
	ast.Inspect(f, func(n ast.Node) bool {
		if !isRecoverCall(n) {
			return true
		}
		seen++
		var def *ast.Ident
		var stmt ast.Node
		switch p := parents[n].(type) {
		case *ast.AssignStmt:
			if len(p.Lhs) == 1 && len(p.Rhs) == 1 {
				def, _ = p.Lhs[0].(*ast.Ident)
				stmt = p
			}
		case *ast.ValueSpec:
			if len(p.Names) == 1 && len(p.Values) == 1 {
				def, stmt = p.Names[0], p
			}
		case *ast.ExprStmt:
			return true // recover() discarded: nothing to render
		}
		if def == nil {
			if !allowedOperand(n) {
				report(n.Pos(), "recover() result used without panicText")
			}
			return true
		}
		if def.Name == "_" {
			return true
		}
		scope := parents[stmt]
		if _, ok := stmt.(*ast.ValueSpec); ok {
			scope = parents[scope] // ValueSpec -> GenDecl -> enclosing block
		}
		vars = append(vars, tracked{name: def.Name, scope: scope, def: def})
		return true
	})

	for _, v := range vars {
		ast.Inspect(v.scope, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok || id.Name != v.name || id == v.def {
				return true
			}
			// Skip selector field names (x.r) and composite-literal keys, which are not uses.
			if sel, ok := parents[id].(*ast.SelectorExpr); ok && sel.Sel == id {
				return true
			}
			if kv, ok := parents[id].(*ast.KeyValueExpr); ok && kv.Key == id {
				return true
			}
			if !allowedOperand(id) {
				report(id.Pos(), "recovered value "+strconv.Quote(v.name)+" used without panicText; a newline in it forges a log line")
			}
			return true
		})
	}
	sort.Strings(violations)
	return violations, seen
}

// TestRecoveredValueIsRenderedOnOneLine: no recovered value in the core family reaches a
// log or an error text except through panicText.
//
// Population: every non-test .go file of the core family (coreFamilySources). Blind
// spots: see recoveredValueViolations; code outside the core family is not scanned
// (SEC-LOG-PANIC-1 item 3 fixed the sites outside it by hand), and a value that is
// stringified without ever being assigned from recover() (a panic re-wrapped by a
// third-party helper) is not seen.
func TestRecoveredValueIsRenderedOnOneLine(t *testing.T) {
	g := guardrules.Rollout(t)
	var seen, rendered int
	for _, path := range coreFamilySources(t) {
		v, n := recoveredValueViolations(t, path, nil)
		seen += n
		for _, msg := range v {
			g.Errorf("%s", msg)
		}
		rendered += countPanicTextCalls(t, path)
	}
	// The population must not drift to nothing: core has dozens of recover sites and
	// every one that logs goes through panicText.
	if seen < 40 {
		g.Errorf("only %d recover() calls seen in the core family; the guard's population drifted", seen)
	}
	if rendered < 30 {
		g.Errorf("only %d panicText calls seen in the core family; the guard's population drifted", rendered)
	}
}

func countPanicTextCalls(t testing.TB, path string) int {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	n := 0
	ast.Inspect(f, func(x ast.Node) bool {
		if call, ok := x.(*ast.CallExpr); ok {
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "panicText" {
				n++
			}
		}
		return true
	})
	return n
}

// recoveredValueBadFixture holds one raw use of each shape the guard must catch: the
// verbs the invariant names, a pass-through to another function, a Sprint, a direct
// operand, and a plain assignment.
const recoveredValueBadFixture = `package fixture

import (
	"fmt"
	"log"
)

func verbV() {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("panicked: %v", r)
		}
	}()
}

func verbS() (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panicked: %s", r)
		}
	}()
	return nil
}

func verbPlusV() {
	defer func() {
		r := recover()
		if r != nil {
			log.Printf("panicked: %+v", r)
		}
	}()
}

func passThrough() {
	defer func() {
		if r := recover(); r != nil {
			logPanic(r)
		}
	}()
}

func sprint() {
	defer func() {
		if r := recover(); r != nil {
			_ = fmt.Sprint(r)
		}
	}()
}

func direct() {
	defer func() {
		log.Printf("panicked: %v", recover())
	}()
}

func logPanic(v any) { log.Print(v) }
`

// recoveredValueGoodFixture is the same shapes done right, plus the uses that are fine:
// a nil test, a re-panic, a discarded recover and a blank assignment.
const recoveredValueGoodFixture = `package fixture

import (
	"fmt"
	"log"
)

func panicText(v any) string { return fmt.Sprint(v) }

func rendered() (err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("panicked: %v", panicText(r))
			err = fmt.Errorf("panicked: %v", panicText(r))
		}
	}()
	return nil
}

func rePanic() {
	defer func() {
		p := recover()
		if p != nil {
			panic(p)
		}
	}()
}

func discarded() {
	defer func() { recover() }()
	defer func() { _ = recover() }()
}
`

// TestRecoveredValueGuard_FlagsRawUses: the scan is red on the bad fixture, one
// violation per raw use, and green on the good one, so it cannot pass vacuously.
func TestRecoveredValueGuard_FlagsRawUses(t *testing.T) {
	bad, seenBad := recoveredValueViolations(t, "bad_fixture", recoveredValueBadFixture)
	if seenBad != 6 {
		t.Errorf("bad fixture: saw %d recover() calls, want 6", seenBad)
	}
	if len(bad) != 6 {
		t.Errorf("bad fixture: %d violations, want 6 (one per raw use):\n%v", len(bad), bad)
	}
	good, seenGood := recoveredValueViolations(t, "good_fixture", recoveredValueGoodFixture)
	if seenGood != 4 {
		t.Errorf("good fixture: saw %d recover() calls, want 4", seenGood)
	}
	if len(good) != 0 {
		t.Errorf("good fixture must be clean, got:\n%v", good)
	}
}
