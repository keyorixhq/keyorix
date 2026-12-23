package core

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// nameTextEntryPoints is the registry of core functions that accept a new free-charset
// name (secret, folder, rotation policy, notification channel, dynamic-secret config,
// secret template, rejection reason template). Rows are added one file each by
// registerNameTextEntryPoint (name_text_entry_point_<function>_test.go,
// REGISTRY-ENTRIES.md); this literal stays empty.
var nameTextEntryPoints = map[string]string{}

func registerNameTextEntryPoint(fn, why string) {
	if _, dup := nameTextEntryPoints[fn]; dup {
		panic("duplicate name-text entry point " + fn)
	}
	nameTextEntryPoints[fn] = why
}

// nameTextRecordTypes are the records whose Name is a free-charset name; a composite
// literal of one of them with a Name key is where such a name is stored.
var nameTextRecordTypes = map[string]bool{
	"models.SecretNode":                 true,
	"models.RotationPolicy":             true,
	"models.NotificationChannel":        true,
	"models.DynamicSecretConfig":        true,
	"models.SecretTemplate":             true,
	"models.RejectionReasonTemplate":    true,
	"models.PersonalAccessToken":        true,
	"storage.RotationPolicyFieldUpdate": true,
	"storage.SecretTemplateFieldUpdate": true,
}

// nameTextFinding is one function the guard reports.
type nameTextFinding struct{ fn, why string }

// checkNameTextEntryPoints parses files (one package's non-test sources) and returns:
//   - every registered entry point that does not reach checkNameText, directly or
//     through at most two calls to functions declared in files;
//   - every function that builds a nameTextRecordTypes literal with a Name key and is
//     neither registered nor called only from registered functions;
//   - every registered name that no file declares (a stale row).
//
// Calls are matched by function or method name, not by type: a method sharing its name
// with a checked function counts as checked. What it does not see: a name stored by
// assigning the field of an existing record (x.Name = v) or through a storage call
// whose argument is not one of these literals. The entry-point rows cover the known
// ones (UpdateNotificationChannel assigns ch.Name; BulkRenameSecrets passes the name to
// storage).
func checkNameTextEntryPoints(files []string, entries map[string]string) ([]nameTextFinding, error) {
	fset := token.NewFileSet()
	decls := map[string][]*ast.FuncDecl{}
	for _, f := range files {
		af, err := parser.ParseFile(fset, f, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		for _, d := range af.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
				decls[fd.Name.Name] = append(decls[fd.Name.Name], fd)
			}
		}
	}
	calls := map[string]map[string]bool{}
	callers := map[string]map[string]bool{}
	literalIn := map[string]bool{}
	for name, fds := range decls {
		calls[name] = map[string]bool{}
		for _, fd := range fds {
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CallExpr:
					var callee string
					switch f := x.Fun.(type) {
					case *ast.Ident:
						callee = f.Name
					case *ast.SelectorExpr:
						callee = f.Sel.Name
					}
					if callee != "" {
						calls[name][callee] = true
						if callers[callee] == nil {
							callers[callee] = map[string]bool{}
						}
						callers[callee][name] = true
					}
				case *ast.CompositeLit:
					if sel, ok := x.Type.(*ast.SelectorExpr); ok {
						if pkg, ok := sel.X.(*ast.Ident); ok && nameTextRecordTypes[pkg.Name+"."+sel.Sel.Name] && hasNameKey(x) {
							literalIn[name] = true
						}
					}
				}
				return true
			})
		}
	}
	var reaches func(fn string, depth int) bool
	reaches = func(fn string, depth int) bool {
		if calls[fn]["checkNameText"] {
			return true
		}
		if depth == 0 {
			return false
		}
		for c := range calls[fn] {
			if c != fn && decls[c] != nil && reaches(c, depth-1) {
				return true
			}
		}
		return false
	}
	var out []nameTextFinding
	for fn := range entries {
		switch {
		case decls[fn] == nil:
			out = append(out, nameTextFinding{fn, "registered but not declared in the scanned files (stale row)"})
		case !reaches(fn, 2):
			out = append(out, nameTextFinding{fn, "registered entry point does not call checkNameText"})
		}
	}
	for fn := range literalIn {
		if _, ok := entries[fn]; ok {
			continue
		}
		cs := callers[fn]
		ok := len(cs) > 0
		for c := range cs {
			if _, reg := entries[c]; !reg {
				ok = false
			}
		}
		if !ok {
			out = append(out, nameTextFinding{fn, "stores a free-charset Name but is not a registered entry point (or called only from one)"})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].fn < out[j].fn })
	return out, nil
}

func hasNameKey(cl *ast.CompositeLit) bool {
	for _, e := range cl.Elts {
		if kv, ok := e.(*ast.KeyValueExpr); ok {
			if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "Name" {
				return true
			}
		}
	}
	return false
}

// TestEveryNameEntryPointChecksNameText keeps the free-charset name rule (name_text.go)
// on every core path that stores such a name. See checkNameTextEntryPoints for what it
// sees and what it does not.
func TestEveryNameEntryPointChecksNameText(t *testing.T) {
	g := guardrules.Rollout(t)
	files, err := srcpath.CoreFamilyGoFiles()
	if err != nil {
		t.Fatal(err)
	}
	if len(nameTextEntryPoints) == 0 {
		t.Fatal("no name-text entry points registered")
	}
	findings, err := checkNameTextEntryPoints(files, nameTextEntryPoints)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		g.Errorf("%s: %s", f.fn, f.why)
	}
}

// TestNameTextGuard_SeesAnUncheckedPath pins what the guard reports, on a hand-built
// package: an entry point without the check, a helper that stores a Name with no
// registered caller, and a stale row; and what it accepts: a check one call deep, and a
// row-insert helper called only from a checked entry point.
func TestNameTextGuard_SeesAnUncheckedPath(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	src := `package core

import (
	"models"
	"storage"
)

func checkNameText(kind, field, name string) error { return nil }
func validateReq(n string) error                    { return checkNameText("k", "name", n) }

func CheckedDirect(n string)  { _ = checkNameText("k", "name", n); insertRow(n) }
func CheckedViaHelper(n string) { _ = validateReq(n) }
func Unchecked(n string)      { _ = &models.SecretTemplate{Name: n} }
func insertRow(n string)      { _ = &models.DynamicSecretConfig{Name: n} }
func strayWriter(n string)    { _ = storage.RotationPolicyFieldUpdate{Name: n} }
func otherField(n string)     { _ = &models.SecretTemplate{Description: n} }
`
	p := filepath.Join(dir, "x.go")
	if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	entries := map[string]string{"CheckedDirect": "", "CheckedViaHelper": "", "Unchecked": "", "Gone": ""}
	got, err := checkNameTextEntryPoints([]string{p}, entries)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range got {
		names = append(names, fmt.Sprintf("%s: %s", f.fn, f.why))
	}
	want := []string{
		"Gone: registered but not declared in the scanned files (stale row)",
		"Unchecked: registered entry point does not call checkNameText",
		"strayWriter: stores a free-charset Name but is not a registered entry point (or called only from one)",
	}
	if !slices.Equal(names, want) {
		t.Fatalf("findings:\n%q\nwant:\n%q", names, want)
	}
}
