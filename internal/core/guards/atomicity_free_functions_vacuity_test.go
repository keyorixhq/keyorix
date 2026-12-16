package guards

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// TestAtomicityGuard_FreeFunctionScanSeesServerAdmin keeps the free-function scans from
// going quiet on the real tree: server/admin must contribute free functions with a
// storage handle (a vacuity guard, like TestCoreWalkersSeeEveryCoreFamilyFile).
func TestAtomicityGuard_FreeFunctionScanSeesServerAdmin(t *testing.T) {
	t.Parallel()
	fset := token.NewFileSet()
	n := 0
	for _, p := range atomicitySources(t) {
		if !strings.HasPrefix(srcpath.CoreFamilyRel(p), "server/admin/") {
			continue
		}
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("cannot parse %s: %v", p, err)
		}
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && freeFunctionHandle(p, fd) != "" {
				n++
			}
		}
	}
	if n < 10 {
		t.Fatalf("only %d free functions with a storage handle found in server/admin: the free-function scans are blind there", n)
	}
}
