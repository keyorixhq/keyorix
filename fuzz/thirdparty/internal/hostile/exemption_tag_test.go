package hostile

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

var kfzTag = regexp.MustCompile(`KFZ-20\d\d-\d{3}`)

// scanKnownExemptions parses the non-test .go files in dir and returns how many exported,
// receiver-less Known* functions it saw and which of them lack a registry id in their doc comment.
func scanKnownExemptions(dir string) (seen int, untagged []string, err error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		return 0, nil, err
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.ParseComments)
		if err != nil {
			return 0, nil, err
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || !strings.HasPrefix(fn.Name.Name, "Known") || !fn.Name.IsExported() {
				continue
			}
			seen++
			if fn.Doc == nil || !kfzTag.MatchString(fn.Doc.Text()) {
				untagged = append(untagged, fn.Name.Name)
			}
		}
	}
	return seen, untagged, nil
}

// TestKnownExemptionsCarryRegistryID is a ratchet: every exported Known* predicate in this package
// exists only because of an unfixed defect, so its doc comment must name the registry record
// (KFZ-YYYY-NNN). The registry lists those places in the record's `exemptions` field and tells us
// to remove them when the defect is fixed upstream; an untagged exemption would never be removed.
func TestKnownExemptionsCarryRegistryID(t *testing.T) {
	seen, untagged, err := scanKnownExemptions(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range untagged {
		t.Errorf("%s has no registry id (KFZ-YYYY-NNN) in its doc comment", name)
	}
	// Zero is the goal: every exemption has been removed once its defect was fixed upstream.
	// TestKnownExemptionsRatchetIsLive proves the scanner still sees exemptions when there are some.
	t.Logf("%d Known* exemption(s) checked", seen)
}

// TestKnownExemptionsRatchetIsLive keeps the ratchet from passing vacuously now that the package
// has no exemptions: the scanner must find both fixture predicates and flag only the untagged one.
func TestKnownExemptionsRatchetIsLive(t *testing.T) {
	seen, untagged, err := scanKnownExemptions(filepath.Join("testdata", "ratchet"))
	if err != nil {
		t.Fatal(err)
	}
	if seen != 2 {
		t.Fatalf("scanner saw %d Known* predicate(s) in testdata/ratchet, want 2: the ratchet is not looking at anything", seen)
	}
	if want := []string{"KnownUntagged"}; !reflect.DeepEqual(untagged, want) {
		t.Fatalf("untagged = %q, want %q", untagged, want)
	}
}
