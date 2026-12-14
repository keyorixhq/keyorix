package cmd

// Static guard for #5536: verify-release must read checksums.txt exactly once, verify the
// signature over those bytes and compare the files with those same bytes. A second read
// (sigverify.Verify opening the path, releaseverify.Verify reading the manifest again, a
// re-read to "check it did not change") lets a checksums.txt swapped A-B-A between the
// reads put an unsigned list in front of the file check.
//
// What it checks: in verify_release.go, exactly one call to releaseverify.ReadManifest and
// no call to a function that reads checksums.txt (or any file) by path: releaseverify.Verify,
// sigverify.Verify, any regularfile.*, os.ReadFile/Open/OpenFile. The match is on the
// syntax tree, so comments and strings never trip it.
//
// What it does not check: other files of this package (none takes a release directory),
// or a read hidden behind a new helper in another package; the behaviour test
// TestVerifyReleaseCommand_ChecksumsABASwap covers the command end to end.

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"testing"
)

// checksumsReadProblems returns what is wrong with how src reads checksums.txt.
func checksumsReadProblems(filename string, src any) ([]string, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filename, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	forbidden := map[string][]string{
		"releaseverify": {"Verify"},
		"sigverify":     {"Verify"},
		"os":            {"ReadFile", "Open", "OpenFile"},
	}
	var probs []string
	reads := 0
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		fn, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkg, ok := fn.X.(*ast.Ident)
		if !ok {
			return true
		}
		switch {
		case pkg.Name == "releaseverify" && fn.Sel.Name == "ReadManifest":
			reads++
		case pkg.Name == "regularfile" || slices.Contains(forbidden[pkg.Name], fn.Sel.Name):
			probs = append(probs, fmt.Sprintf("%s: %s.%s reads a file by path; use the bytes ReadManifest returned",
				fset.Position(call.Pos()), pkg.Name, fn.Sel.Name))
		}
		return true
	})
	if reads != 1 {
		probs = append(probs, fmt.Sprintf("%s: %d calls to releaseverify.ReadManifest, want exactly 1", filename, reads))
	}
	return probs, nil
}

func TestVerifyReleaseReadsChecksumsOnce(t *testing.T) {
	probs, err := checksumsReadProblems("verify_release.go", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range probs {
		t.Error(p)
	}

	// The guard must fire on the shape it exists to stop (the code before #5536).
	const before = `package cmd
func run(dir string) {
	sig, _ := sigverify.Verify(opts)
	res, _ := releaseverify.Verify(dir)
	b, _ := regularfile.ReadFile(releaseverify.ChecksumsFile, dir)
}`
	probs, err = checksumsReadProblems("before.go", before)
	if err != nil {
		t.Fatal(err)
	}
	if len(probs) != 4 {
		t.Errorf("guard missed the pre-#5536 shape, got %d problems, want 4: %q", len(probs), probs)
	}
}
