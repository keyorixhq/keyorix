package main

import (
	"bytes"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/encryption"
)

// fipsSelfTestRefusalPrefix returns the prefix main() passes to
// operatorFixWith when encryption.BootFIPSSelfTest fails, and fails the test
// unless the body of that `if err := encryption.BootFIPSSelfTest(); err != nil`
// is exactly `bootFatal(operatorFixWith("<prefix>", err))`.
func fipsSelfTestRefusalPrefix(t *testing.T) string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var hook *ast.IfStmt
	ast.Inspect(f, func(n ast.Node) bool {
		is, ok := n.(*ast.IfStmt)
		if !ok || is.Init == nil {
			return true
		}
		if as, ok := is.Init.(*ast.AssignStmt); ok && len(as.Rhs) == 1 {
			if c, ok := as.Rhs[0].(*ast.CallExpr); ok && types.ExprString(c.Fun) == "encryption.BootFIPSSelfTest" {
				hook = is
			}
		}
		return true
	})
	if hook == nil {
		t.Fatal("main.go: no `if err := encryption.BootFIPSSelfTest(); err != nil` found")
	}
	fail := func() {
		t.Helper()
		t.Fatalf("main.go: the FIPS self-test refusal must be exactly bootFatal(operatorFixWith(\"<prefix>\", err)) so it exits %d like the other operator-fix refusals, got a body of %d statement(s) starting with %s",
			exitOperatorFix, len(hook.Body.List), stmtCall(hook.Body.List))
	}
	if len(hook.Body.List) != 1 {
		fail()
	}
	es, ok := hook.Body.List[0].(*ast.ExprStmt)
	if !ok {
		fail()
	}
	outer, ok := es.X.(*ast.CallExpr)
	if !ok || types.ExprString(outer.Fun) != "bootFatal" || len(outer.Args) != 1 {
		fail()
	}
	inner, ok := outer.Args[0].(*ast.CallExpr)
	if !ok || types.ExprString(inner.Fun) != "operatorFixWith" || len(inner.Args) != 2 {
		fail()
	}
	lit, ok := inner.Args[0].(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		fail()
	}
	if id, ok := inner.Args[1].(*ast.Ident); !ok || id.Name != "err" {
		fail()
	}
	prefix, err := strconv.Unquote(lit.Value)
	if err != nil {
		t.Fatal(err)
	}
	return prefix
}

// stmtCall names the called function of the first statement, for the failure message.
func stmtCall(list []ast.Stmt) string {
	if len(list) == 0 {
		return "nothing"
	}
	if es, ok := list[0].(*ast.ExprStmt); ok {
		if c, ok := es.X.(*ast.CallExpr); ok {
			return types.ExprString(c.Fun)
		}
	}
	return "a non-call statement"
}

// TestMain_FIPSSelfTestRefusalExits78 (FIPS-EXIT-78, decision D9): the FIPS
// 140-only boot self-test refusal is an operator fix like the other refusals,
// so it exits 78 with the operator hint last on stderr and the shipped systemd
// unit stops retrying it. It reads the refusal statement out of main() and runs
// that same call on a stubbed *encryption.FIPSSelfTestError in a child process,
// because main() cannot fail the self-test on a good build (no CI job runs
// GODEBUG=fips140=only, and under it every path passes). What it does not see:
// a second BootFIPSSelfTest call elsewhere in main.go (the wiring test pins the
// one before runStartupValidation).
func TestMain_FIPSSelfTestRefusalExits78(t *testing.T) {
	const childEnv = "KEYORIX_TEST_FIPS_REFUSAL_PREFIX"
	if prefix, ok := os.LookupEnv(childEnv); ok {
		bootFatal(operatorFixWith(prefix, &encryption.FIPSSelfTestError{Path: "dek-wrap", Err: errors.New("stubbed failure")}))
		return // not reached: bootFatal exits
	}
	prefix := fipsSelfTestRefusalPrefix(t)

	cmd := exec.Command(os.Args[0], "-test.run", "^TestMain_FIPSSelfTestRefusalExits78$") //nolint:gosec // this test binary
	cmd.Env = append(os.Environ(), childEnv+"="+prefix)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		t.Fatalf("child: want an exit status, got %v\n%s", err, stderr.String())
	}
	out := stderr.String()
	if code := ee.ExitCode(); code != 78 {
		t.Fatalf("FIPS self-test refusal exited %d, want 78 (operator fix)\n%s", code, out)
	}
	const msg = "Refusing to start: fips140 self-test failed on dek-wrap: stubbed failure"
	if !strings.Contains(out, msg) {
		t.Errorf("stderr lacks %q:\n%s", msg, out)
	}
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if last := lines[len(lines)-1]; last != bootHint(exitOperatorFix) {
		t.Errorf("last stderr line = %q, want the exit-78 hint %q", last, bootHint(exitOperatorFix))
	}
}
