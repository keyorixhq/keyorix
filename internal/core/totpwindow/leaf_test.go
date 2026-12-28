package totpwindow

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// modulePath is this repository's module path: no non-test file here may import
// anything under it.
const modulePath = "github.com/keyorixhq/keyorix"

// TestTOTPWindowStaysALeaf fails when a non-test file in this package imports
// anything from this module. Standard library and the TOTP library are allowed.
// See internal/auditverify/anchorbundle/leaf_test.go for the stdlib-only form.
func TestTOTPWindowStaysALeaf(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		af, err := parser.ParseFile(fset, f, src, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		for _, imp := range af.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if p == modulePath || strings.HasPrefix(p, modulePath+"/") {
				t.Errorf("%s imports %q: package totpwindow must stay a leaf (no module imports)", f, p)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no production files found; is the test running in the package dir?")
	}
}
