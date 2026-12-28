package i18n

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const i18nImportPath = "github.com/keyorixhq/keyorix/internal/i18n"

// i18nKeyCall is one i18n.T / i18n.MustT call whose first argument is a string
// literal.
type i18nKeyCall struct {
	pos token.Position
	key string
}

// scanI18nKeyCalls returns the string-literal message IDs passed to i18n.T and
// i18n.MustT in one Go source file. It resolves the local name of the i18n
// import (so an aliased import is still seen) and ignores calls whose first
// argument is not a literal (a variable or a concatenation cannot be checked
// statically; see TestEveryI18nKeyLiteralExistsInEnglish for the stated gap).
func scanI18nKeyCalls(fset *token.FileSet, filename string, src []byte) ([]i18nKeyCall, error) {
	f, err := parser.ParseFile(fset, filename, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	local := ""
	for _, imp := range f.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil || path != i18nImportPath {
			continue
		}
		local = "i18n"
		if imp.Name != nil {
			local = imp.Name.Name
		}
	}
	if local == "" || local == "_" || local == "." {
		return nil, nil
	}
	var calls []i18nKeyCall
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || (sel.Sel.Name != "T" && sel.Sel.Name != "MustT") {
			return true
		}
		if x, ok := sel.X.(*ast.Ident); !ok || x.Name != local {
			return true
		}
		lit, ok := call.Args[0].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		key, err := strconv.Unquote(lit.Value)
		if err != nil {
			return true
		}
		calls = append(calls, i18nKeyCall{pos: fset.Position(lit.Pos()), key: key})
		return true
	})
	return calls, nil
}

// TestScanI18nKeyCalls_FindsLiteralKeys pins the scanner itself: it must see
// plain and aliased calls and must skip non-literal arguments, other packages'
// T and files that do not import i18n. A guard nobody has watched find a bad
// key is not a guard.
func TestScanI18nKeyCalls_FindsLiteralKeys(t *testing.T) {
	src := []byte(`package x

import (
	i18n "github.com/keyorixhq/keyorix/internal/i18n"
	other "example.com/other"
)

func f(dynamic string) {
	_ = i18n.T("SuccessSecretShared", nil)
	_ = i18n.MustT("NoSuchKeyAnywhere", nil)
	_ = i18n.T(dynamic, nil)
	_ = i18n.T("a"+"b", nil)
	_ = other.T("NotOurs", nil)
}
`)
	fset := token.NewFileSet()
	calls, err := scanI18nKeyCalls(fset, "x.go", src)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range calls {
		got = append(got, c.key)
	}
	want := []string{"SuccessSecretShared", "NoSuchKeyAnywhere"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("scanner found %v, want %v", got, want)
	}
	if calls[1].pos.Line != 10 {
		t.Fatalf("position of second key = line %d, want 10", calls[1].pos.Line)
	}

	none, err := scanI18nKeyCalls(token.NewFileSet(), "y.go", []byte("package y\n\nfunc g() { _ = T(\"Unqualified\", nil) }\n"))
	if err != nil || len(none) != 0 {
		t.Fatalf("file without the i18n import: calls=%v err=%v, want none", none, err)
	}
}

// TestEveryI18nKeyLiteralExistsInEnglish fails when production code under
// server/ or internal/ calls i18n.T / i18n.MustT with a string-literal key that
// is absent from locales/en.json. i18n.T answers an unknown key with the key
// itself, so such a call ships "SuccessSecretShared" to the client instead of a
// sentence (#6125: POST /api/v1/secrets/{id}/share and PUT /api/v1/shares/{id}).
//
// It does NOT check keys passed as a variable or built by concatenation, other
// locales (en is the fallback language and the only complete one), or message
// templates with placeholders.
func TestEveryI18nKeyLiteralExistsInEnglish(t *testing.T) {
	en, err := os.ReadFile(filepath.Join("locales", "en.json"))
	if err != nil {
		t.Fatal(err)
	}
	var messages map[string]json.RawMessage
	if err := json.Unmarshal(en, &messages); err != nil {
		t.Fatalf("locales/en.json: %v", err)
	}

	root := filepath.Join("..", "..")
	fset := token.NewFileSet()
	var missing []string
	scanned := 0
	for _, dir := range []string{"server", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				switch d.Name() {
				case "testdata", "node_modules", "vendor":
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			// Cheap pre-filter: only files importing i18n are parsed.
			if !bytes.Contains(src, []byte(`"`+i18nImportPath+`"`)) {
				return nil
			}
			calls, err := scanI18nKeyCalls(fset, path, src)
			if err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
			scanned++
			for _, c := range calls {
				if _, ok := messages[c.key]; !ok {
					rel, relErr := filepath.Rel(root, path)
					if relErr != nil {
						rel = path
					}
					missing = append(missing, fmt.Sprintf("%s:%d: i18n key %q is not in internal/i18n/locales/en.json",
						filepath.ToSlash(rel), c.pos.Line, c.key))
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if scanned == 0 {
		t.Fatal("scanned no file that imports internal/i18n: the walk root is wrong, the guard is vacuous")
	}
	sort.Strings(missing)
	for _, m := range missing {
		t.Error(m)
	}
}
