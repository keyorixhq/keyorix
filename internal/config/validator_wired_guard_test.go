package config

// validator_wired_guard_test.go -- a `validate*(c *Config)` function that no
// production code references is a check that never runs. Its own unit test
// proves the function, not the wiring, so the gap stays invisible:
// validateAuditAnchorPublication sat unreferenced until CONFIG-ANCHOR-VALIDATE-1.
// Every such function must be reached from non-test code, normally as one line
// in configValidators (config.go) or from a section validator that is.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

// validatorFloor is how many validate*(c *Config) functions the scan must find
// in this package; a walker that silently finds none would pass vacuously.
const validatorFloor = 8

// unreferencedConfigValidators returns the names of the top-level functions
// `validate*(c *Config)` declared in src (file name -> source) that no
// identifier in any of the files refers to, and how many it inspected.
func unreferencedConfigValidators(t testing.TB, src map[string]string) (unreferenced []string, inspected int) {
	t.Helper()
	fset := token.NewFileSet()
	declared := map[string]bool{}
	refs := map[string]bool{}
	for name, body := range src {
		f, err := parser.ParseFile(fset, name, body, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		declNames := map[*ast.Ident]bool{}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			declNames[fd.Name] = true
			if fd.Recv == nil && strings.HasPrefix(fd.Name.Name, "validate") && takesOnlyConfigPointer(fd) {
				declared[fd.Name.Name] = true
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && !declNames[id] {
				refs[id.Name] = true
			}
			return true
		})
	}
	for name := range declared {
		if !refs[name] {
			unreferenced = append(unreferenced, name)
		}
	}
	sort.Strings(unreferenced)
	return unreferenced, len(declared)
}

func takesOnlyConfigPointer(fd *ast.FuncDecl) bool {
	params := fd.Type.Params.List
	if len(params) != 1 || len(params[0].Names) > 1 {
		return false
	}
	star, ok := params[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	id, ok := star.X.(*ast.Ident)
	return ok && id.Name == "Config"
}

func TestEveryConfigValidatorIsWired(t *testing.T) {
	g := guardrules.Rollout(t)
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	src := map[string]string{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := os.ReadFile(name) // #nosec G304 -- file names come from reading the package directory
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		src[name] = string(b)
	}
	unreferenced, inspected := unreferencedConfigValidators(t, src)
	if inspected < validatorFloor {
		t.Fatalf("found only %d validate*(c *Config) functions in %d non-test files (floor %d): the scan is broken", inspected, len(src), validatorFloor)
	}
	for _, name := range unreferenced {
		g.Errorf("%s is never referenced from non-test code, so the check never runs at config load: add it to configValidators in config.go (or call it from a section validator that is listed there), or delete it if it is dead", name)
	}
	t.Logf("scanned %d validate*(c *Config) functions in %d non-test files", inspected, len(src))
}

// The scan flags a validator nothing references and accepts one that is
// listed in a slice or called, so a green guard means something.
func TestConfigValidatorScanFlagsAnUnreferencedValidator(t *testing.T) {
	src := map[string]string{
		"a.go": `package config
func validateWired(c *Config) error { return nil }
func validateCalled(c *Config) error { return nil }
func validateDead(c *Config) error { return nil }
func validateOtherShape(s string) error { return nil }
func (c *Config) validateMethod() error { return nil }
var configValidators = []func(*Config) error{validateWired}
func run(c *Config) error { return validateCalled(c) }
`,
	}
	got, inspected := unreferencedConfigValidators(t, src)
	if inspected != 3 || len(got) != 1 || got[0] != "validateDead" {
		t.Fatalf("got unreferenced %v out of %d validators, want [validateDead] out of 3", got, inspected)
	}
}
