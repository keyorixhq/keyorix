package rotation

// Class guard for INV-ROTATION-lost-create-reply-reconciled: every generate-upstream backend
// this build registers must have a row naming the tests that prove what happens when its create
// call may have succeeded although the reply was lost. The rows are static, so a build that
// excludes an engine (noaws, nogcp, noazure, lean) still checks that the named tests exist.

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strings"
	"testing"
)

// lostReplyProofs maps a registered cloud executor kind to the tests that prove its lost-create-
// reply behaviour: the first lost reply leaves no unrecorded credential (or names it, see
// disposition), the second a 4xx refusal triggers no cleanup. A new generate-upstream backend
// needs a row here, in its own commit with its tests.
var lostReplyProofs = map[string]lostReplyProof{
	"aws-iam": {
		disposition: "re-lists the user's keys and deletes every key not in the listing taken before the create",
		tests:       []string{"TestAWSIAMLostCreateReply_RemovesOnlyTheNewKey", "TestAWSIAMCreateRefused_NoReconcile", "TestAWSIAMLostCreateReply_RealClient"},
	},
	"azure-app": {
		disposition: "removes only the secret carrying this attempt's random displayName",
		tests:       []string{"TestAzureUnreadableAddReply_RemovesOnlyThisAttemptsSecret", "TestAzureAddRefused_NoLookupNoRemove"},
	},
	"gcp-service-account": {
		disposition: "deletes nothing (a key has no client-chosen marker); names the key or the candidates new since the first listing",
		tests:       []string{"TestGCPSAUnreadableCreateReply_NamesNewKeyDeletesNothing", "TestGCPSACreateRefused_NoSecondList"},
	},
}

type lostReplyProof struct {
	disposition string
	tests       []string
}

// declaredTestFuncs returns every Test function declared in the package's _test.go files,
// whatever their build constraints.
func declaredTestFuncs(t testing.TB) map[string]bool {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	fset := token.NewFileSet()
	out := map[string]bool{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, e.Name(), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", e.Name(), err)
		}
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv == nil && strings.HasPrefix(fn.Name.Name, "Test") {
				out[fn.Name.Name] = true
			}
		}
	}
	return out
}

// lostReplyViolations checks every executor (keyed by registered kind) that generates
// upstream against proofs and returns one line per violation, sorted. declared is the set of
// Test functions that exist.
func lostReplyViolations(execs map[string]Executor, proofs map[string]lostReplyProof, declared map[string]bool) []string {
	var out []string
	for kind, ex := range execs {
		if _, generating := ex.(GeneratingExecutor); !generating {
			continue
		}
		if _, ok := proofs[kind]; !ok {
			out = append(out, kind+": generate-upstream backend has no lostReplyProofs row (what happens when its create call succeeded but the reply was lost?)")
		}
	}
	for kind, p := range proofs {
		if p.disposition == "" || len(p.tests) < 2 {
			out = append(out, kind+": row needs a disposition and at least two tests (reply lost, create refused)")
		}
		for _, name := range p.tests {
			if !declared[name] {
				out = append(out, kind+": row names "+name+", which is not a Test function in this package")
			}
		}
	}
	slices.Sort(out)
	return out
}

func registeredGeneratingKinds() map[string]Executor {
	execs := make(map[string]Executor, len(cloudExecutors))
	for kind := range cloudExecutors {
		ex, _ := LookupCloudExecutor(kind, CloudExecutorParams{Name: "lostreply-" + kind, Region: "us-east-1", AllowedRefs: []string{"lostreply-"}})
		execs[kind] = ex
	}
	return execs
}

func TestEveryGeneratingBackendHasLostReplyProof(t *testing.T) {
	execs := registeredGeneratingKinds()
	t.Logf("checked %d registered cloud executors", len(execs))
	for _, v := range lostReplyViolations(execs, lostReplyProofs, declaredTestFuncs(t)) {
		t.Error(v)
	}
}

// plantedGenerator generates upstream and has no lostReplyProofs row.
type plantedGenerator struct{}

func (plantedGenerator) Name() string                                 { return "planted" }
func (plantedGenerator) Type() string                                 { return "planted-generator" }
func (plantedGenerator) Rotate(context.Context, string, string) error { return nil }
func (plantedGenerator) GenerateUpstream(context.Context, string) (string, error) {
	return "", nil
}

// The guard goes red on the shapes it exists to catch: a new backend without a row, a row that
// names a test that does not exist, and a row with no disposition or a single test.
func TestEveryGeneratingBackendHasLostReplyProof_GoesRed(t *testing.T) {
	declared := declaredTestFuncs(t)
	execs := map[string]Executor{"planted-generator": plantedGenerator{}}
	if got := lostReplyViolations(execs, lostReplyProofs, declared); len(got) != 1 || !strings.HasPrefix(got[0], "planted-generator: ") {
		t.Fatalf("a backend without a row must give exactly one violation, got %q", got)
	}
	row := lostReplyProof{disposition: "d", tests: []string{"TestEveryGeneratingBackendHasLostReplyProof", "TestEveryGeneratingBackendHasLostReplyProof_GoesRed"}}
	if got := lostReplyViolations(execs, map[string]lostReplyProof{"planted-generator": row}, declared); len(got) != 0 {
		t.Fatalf("a backend with a complete row must pass, got %q", got)
	}
	bad := map[string]lostReplyProof{
		"missing test":   {disposition: "d", tests: []string{"TestDoesNotExist", row.tests[0]}},
		"no disposition": {tests: row.tests},
		"one test":       {disposition: "d", tests: row.tests[:1]},
	}
	for name, p := range bad {
		if got := lostReplyViolations(nil, map[string]lostReplyProof{"x": p}, declared); len(got) != 1 {
			t.Errorf("%s: want exactly one violation, got %q", name, got)
		}
	}
}
