package guardrules

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

const mutantsDir = "docs/guard-mutants.d"

// callsCalibrate reports whether the source of a test function contains a real
// call to Calibrate (bare or guardrules.Calibrate); a mention in a comment or a
// string does not count.
func callsCalibrate(funcSrc string) bool {
	file, err := parser.ParseFile(token.NewFileSet(), "", "package p\n"+funcSrc, 0)
	if err != nil {
		return false
	}
	found := false
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch fn := call.Fun.(type) {
		case *ast.Ident:
			found = found || fn.Name == "Calibrate"
		case *ast.SelectorExpr:
			if x, ok := fn.X.(*ast.Ident); ok && x.Name == "guardrules" && fn.Sel.Name == "Calibrate" {
				found = true
			}
		case *ast.IndexExpr: // explicit instantiation: Calibrate[T](...)
			if id, ok := fn.X.(*ast.Ident); ok && id.Name == "Calibrate" {
				found = true
			}
		}
		return true
	})
	return found
}

// TestGuardMutants_RowsNameRealCalibrations: every docs/guard-mutants.d row
// names a guard test and a calibration test that both exist in its package, and a
// `guardrules` calibration really calls Calibrate (a row cannot claim coverage a
// test does not give).
func TestGuardMutants_RowsNameRealCalibrations(t *testing.T) {
	root := srcpath.RepoRoot()
	files, err := filepath.Glob(filepath.Join(root, filepath.FromSlash(mutantsDir), "*.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 5 {
		t.Fatalf("%d calibration rows in %s: the ledger was emptied", len(files), mutantsDir)
	}
	for _, f := range files {
		data, err := os.ReadFile(f) // #nosec G304 -- fixed directory
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range checkMutantRow(root, filepath.Base(f), string(data)) {
			t.Error(p)
		}
	}
}

func checkMutantRow(root, name, data string) []string {
	var rows []string
	for line := range strings.SplitSeq(data, "\n") {
		if strings.TrimSpace(line) != "" && !strings.HasPrefix(line, "#") {
			rows = append(rows, line)
		}
	}
	if len(rows) != 1 {
		return []string{name + ": want exactly one row"}
	}
	f := strings.Split(rows[0], "\t")
	if len(f) != 5 || f[4] == "" || (f[3] != "guardrules" && f[3] != "own") {
		return []string{name + ": want 5 columns (guard_test, package, calibration_test, harness guardrules|own, note)"}
	}
	if want := strings.ReplaceAll(f[1], "/", "__") + "__" + f[0] + ".tsv"; name != want {
		return []string{name + ": file name must be " + want}
	}
	bodies, err := testFuncBodies(filepath.Join(root, filepath.FromSlash(f[1])))
	if err != nil {
		return []string{name + ": " + err.Error()}
	}
	var out []string
	if _, ok := bodies[f[0]]; !ok {
		out = append(out, name+": guard test "+f[0]+" does not exist in "+f[1])
	}
	body, ok := bodies[f[2]]
	switch {
	case !ok:
		out = append(out, name+": calibration test "+f[2]+" does not exist in "+f[1])
	case f[3] == "guardrules" && !callsCalibrate(body):
		out = append(out, name+": "+f[2]+" does not call guardrules.Calibrate")
	}
	return out
}

// testFuncBodies maps every Test function of dir's _test.go files to its source.
func testFuncBodies(dir string) (map[string]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	fset := token.NewFileSet()
	out := map[string]string{}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		fn := filepath.Join(dir, e.Name())
		src, err := os.ReadFile(fn) // #nosec G304 -- file listed from the package dir
		if err != nil {
			return nil, err
		}
		file, err := parser.ParseFile(fset, fn, src, 0)
		if err != nil {
			return nil, err
		}
		for _, d := range file.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv == nil && strings.HasPrefix(fd.Name.Name, "Test") {
				out[fd.Name.Name] = string(src[fset.Position(fd.Pos()).Offset:fset.Position(fd.End()).Offset])
			}
		}
	}
	return out, nil
}

// TestGuardMutants_RowCheckCalibration: the row checker rejects a row naming a
// missing guard, a missing calibration, a calibration that does not call the
// harness, and a wrong file name.
func TestGuardMutants_RowCheckCalibration(t *testing.T) {
	root := srcpath.RepoRoot()
	const pkg = "internal/guardrules"
	check := func(row [4]string) []string { // guard, calibration, harness, name suffix
		name := strings.ReplaceAll(pkg, "/", "__") + "__" + row[0] + ".tsv"
		if row[3] != "" {
			name = row[3]
		}
		return checkMutantRow(root, name, row[0]+"\t"+pkg+"\t"+row[1]+"\t"+row[2]+"\tnote\n")
	}
	Calibrate(t, check,
		Clean("real guard and calibration", [4]string{"TestBoundRatchet", "TestBoundRatchet_Calibration", "guardrules", ""}),
		Mutant("guard does not exist", [4]string{"TestNoSuchGuard", "TestBoundRatchet_Calibration", "guardrules", ""}, "guard test TestNoSuchGuard does not exist"),
		Mutant("calibration does not exist", [4]string{"TestBoundRatchet", "TestNoSuchCalibration", "guardrules", ""}, "calibration test TestNoSuchCalibration does not exist"),
		Mutant("calibration never calls the harness", [4]string{"TestBoundRatchet", "TestBoundRatchet_RegistryMatchesSource", "guardrules", ""}, "does not call guardrules.Calibrate"),
		Mutant("wrong file name", [4]string{"TestBoundRatchet", "TestBoundRatchet_Calibration", "guardrules", "x.tsv"}, "file name must be"),
	)
	Calibrate(t, func(src string) []string {
		if callsCalibrate(src) {
			return nil
		}
		return []string{"no call"}
	},
		Clean("bare call", "func TestX(t *testing.T) { Calibrate(t, f) }"),
		Clean("qualified call", "func TestX(t *testing.T) { guardrules.Calibrate(t, f) }"),
		Mutant("call only in a comment", "func TestX(t *testing.T) {\n\t// Calibrate(t, f)\n}", "no call"),
		Mutant("call only in a string", "func TestX(t *testing.T) { _ = \"Calibrate(t, f)\" }", "no call"),
	)
}
