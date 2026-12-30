package i18n

import (
	"encoding/json"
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

// Issue #6125: share create and update answered with the raw keys SuccessSecretShared and
// SuccessShareUpdated, because T returns the key itself when the catalog has no entry and
// nothing noticed. Every literal key a server/ call site passes to T or MustT must exist in
// en.json, the catalog every other locale falls back to.
//
// What it does not cover: a key built at run time (a variable, a concatenation) is not a
// literal and is skipped, and so are _test.go files, which may use made-up keys on purpose.
// serverLiteralKeyCallsFloor keeps the scan from passing vacuously if the walk or the
// matcher stops finding calls.
const serverLiteralKeyCallsFloor = 20

func TestEveryLiteralServerKeyExistsInEnglish(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("locales", "en.json"))
	if err != nil {
		t.Fatal(err)
	}
	var catalog map[string]json.RawMessage
	if err := json.Unmarshal(raw, &catalog); err != nil {
		t.Fatal(err)
	}

	root := filepath.Join("..", "..", "server")
	fset := token.NewFileSet()
	var missing []string
	calls := 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			t.Errorf("parse %s: %v", path, perr)
			return nil
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || (sel.Sel.Name != "T" && sel.Sel.Name != "MustT") {
				return true
			}
			if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "i18n" {
				return true
			}
			lit, ok := call.Args[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			key, uerr := strconv.Unquote(lit.Value)
			if uerr != nil {
				return true
			}
			calls++
			if _, found := catalog[key]; !found {
				missing = append(missing, key+"  ("+fset.Position(call.Pos()).String()+")")
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls < serverLiteralKeyCallsFloor {
		t.Fatalf("found only %d literal i18n.T/MustT calls under server/; the scan is not looking where it should", calls)
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("%d literal i18n key(s) used under server/ are missing from locales/en.json, so the client sees the raw key:\n  %s",
			len(missing), strings.Join(missing, "\n  "))
	}
}

// Issue #6125: the two share messages exist in every locale file, not only in en.json, with
// text that is not the key itself.
func TestShareSuccessMessagesExistInEveryLocale(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("locales", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no locale files found: %v", err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var catalog map[string]struct {
			Other string `json:"other"`
		}
		if err := json.Unmarshal(raw, &catalog); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for _, key := range []string{"SuccessSecretShared", "SuccessShareUpdated"} {
			if got := catalog[key].Other; got == "" || got == key {
				t.Errorf("%s: %s has no translation (got %q)", filepath.Base(f), key, got)
			}
		}
	}
}
