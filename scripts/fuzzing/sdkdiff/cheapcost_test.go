package sdkdiff

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/keyorixhq/keyorix/internal/core"
)

// TestBcryptCostIsTestOnly pins what keeps the cheap bcrypt cost of TestMain out of
// a production build. The cost is lowered only by core.SetBcryptCostForTesting
// from a _test.go file of this package; no non-test file of the package may call
// it, and the production default in internal/core stays 12 (it is a variable only
// that function writes). It does not scan the rest of the repository: that is a
// repo-wide guard and is not part of this change.
func TestBcryptCostIsTestOnly(t *testing.T) {
	if got := core.PasswordHashCost(); got != bcrypt.MinCost {
		t.Fatalf("TestMain should have set cost %d for this package's tests, got %d", bcrypt.MinCost, got)
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(filepath.Clean(name))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if strings.Contains(string(src), "SetBcryptCostForTesting") {
			t.Errorf("%s: a non-test file of the package calls SetBcryptCostForTesting", name)
		}
	}
	prod, err := os.ReadFile(filepath.Join("..", "..", "..", "internal", "core", "bcrypt_cost.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(prod), "bcryptCost.Store(12)") {
		t.Error("internal/core/bcrypt_cost.go no longer initialises the production cost to 12; re-read this test")
	}
}
