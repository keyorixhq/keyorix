package hostile

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var kfzTag = regexp.MustCompile(`KFZ-20\d\d-\d{3}`)

// TestKnownExemptionsCarryRegistryID is a ratchet: every exported Known* predicate in this package
// exists only because of an unfixed defect, so its doc comment must name the registry record
// (KFZ-YYYY-NNN). The registry lists those places in the record's `exemptions` field and tells us
// to remove them when the defect is fixed upstream; an untagged exemption would never be removed.
func TestKnownExemptionsCarryRegistryID(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	seen := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || !strings.HasPrefix(fn.Name.Name, "Known") || !fn.Name.IsExported() {
				continue
			}
			seen++
			if fn.Doc == nil || !kfzTag.MatchString(fn.Doc.Text()) {
				t.Errorf("%s: %s has no registry id (KFZ-YYYY-NNN) in its doc comment", name, fn.Name.Name)
			}
		}
	}
	// Zero is the goal: every exemption has been removed once its defect was fixed upstream
	// (the last one, KnownAzcoreNestedErrorBody, went with azcore v1.24.1).
	t.Logf("%d Known* exemption(s) checked", seen)
}
