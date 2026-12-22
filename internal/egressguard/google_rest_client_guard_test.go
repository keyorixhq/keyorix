package egressguard

// TestGoogleRESTServicesUseAHardenedHTTPClient is the class guard of issue #5821: a Google
// REST SDK service (google.golang.org/api/<svc>/v<N>) built without option.WithHTTPClient
// runs on the SDK default HTTP client, which has no timeout, follows redirects with the
// credentialed request and inflates a reply without a limit. Both instances found
// (internal/rotation/gcpsa.go, internal/dynamic/gcp.go) now pass the client from
// connect.GoogleAPIHTTPClient; this guard keeps the next caller from repeating it.
//
// How sites are found: every non-test .go file under the repository root, in every module,
// build tags ignored (the same walk and skip rules as TestEgressSitesAreInventoried), is
// parsed, and every call <name>.NewService(...) or <name>.New(...) where <name> is the
// file's import name of a package matching googleRESTServicePkg is a site. NewService is
// compliant when an option.WithHTTPClient(...) call appears anywhere in its arguments (so
// append(opts, option.WithHTTPClient(hc))... counts) and its argument is not
// http.DefaultClient. New(*http.Client) is the SDK's deprecated constructor and is always a
// finding. A site may be accepted by a `// google-rest-client-ok: <reason>` comment on the
// call's line or the line above (docs/guard-rollout-contract.md rule 3: no hand-kept list).
//
// What it does NOT check: that the client passed is the hardened one (a hand-built
// &http.Client{} passes; the egress inventory and review cover that), options spread from a
// variable built elsewhere (`opts...` with no visible WithHTTPClient is a finding, fail
// closed, accept it with the marker), the gRPC Google clients (cloud.google.com/go/...,
// which do not use net/http), and the auth library's own token/metadata client.
//
// Rollout: report-only on its first day (docs/guard-rollout.d/TestGoogleRESTServicesUseAHardenedHTTPClient.tsv).

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// googleRESTServicePkg matches a generated Google REST service package, e.g.
// google.golang.org/api/iam/v1 or google.golang.org/api/iamcredentials/v1, and not the
// support packages (option, transport/http, googleapi, iterator).
var googleRESTServicePkg = regexp.MustCompile(`^google\.golang\.org/api/[a-z0-9]+/v[0-9][a-z0-9]*$`)

const (
	googleOptionPkg      = "google.golang.org/api/option"
	googleRESTClientMark = "google-rest-client-ok:"
)

// googleRESTSite is one constructor call of a Google REST service.
type googleRESTSite struct {
	File, Call string
	Line       int
	Problem    string // empty when compliant
}

// markedLines returns the lines carrying a google-rest-client-ok marker with a reason.
func markedLines(fset *token.FileSet, f *ast.File) map[int]bool {
	out := map[int]bool{}
	for _, cg := range f.Comments {
		for _, c := range cg.List {
			_, reason, ok := strings.Cut(c.Text, googleRESTClientMark)
			if ok && strings.TrimSpace(reason) != "" {
				out[fset.Position(c.Pos()).Line] = true
			}
		}
	}
	return out
}

// scanGoogleREST returns the Google REST service constructor calls of one parsed file.
func scanGoogleREST(fset *token.FileSet, f *ast.File, rel string) []googleRESTSite {
	names := localNames(f)
	marked := markedLines(fset, f)
	var out []googleRESTSite
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		p, sym, ok := selector(names, call.Fun)
		if !ok || !googleRESTServicePkg.MatchString(p) || (sym != "NewService" && sym != "New") {
			return true
		}
		line := fset.Position(call.Pos()).Line
		s := googleRESTSite{File: rel, Line: line, Call: p + "." + sym}
		switch {
		case marked[line] || marked[line-1]:
		case sym == "New":
			s.Problem = "deprecated New(*http.Client) constructor"
		default:
			s.Problem = withHTTPClientProblem(names, call.Args)
		}
		out = append(out, s)
		return true
	})
	return out
}

// withHTTPClientProblem returns "" when args contain option.WithHTTPClient(x) with x not
// http.DefaultClient, else what is wrong.
func withHTTPClientProblem(names map[string]string, args []ast.Expr) string {
	found, defaultClient := false, false
	for _, a := range args {
		ast.Inspect(a, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if p, sym, ok := selector(names, call.Fun); ok && p == googleOptionPkg && sym == "WithHTTPClient" {
				found = true
				if len(call.Args) == 1 {
					if cp, csym, ok := selector(names, call.Args[0]); ok && cp == "net/http" && csym == "DefaultClient" {
						defaultClient = true
					}
				}
			}
			return true
		})
	}
	switch {
	case !found:
		return "no option.WithHTTPClient: the service runs on the SDK default HTTP client"
	case defaultClient:
		return "option.WithHTTPClient(http.DefaultClient) is the default client"
	}
	return ""
}

// scanGoogleRESTTree parses every non-test Go file under root.
func scanGoogleRESTTree(root string) ([]googleRESTSite, error) {
	var all []googleRESTSite
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && skipDir(root, p) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(p) // #nosec G304 -- a .go file found by walking the repository root
		if err != nil {
			return err
		}
		if !strings.Contains(string(src), "google.golang.org/api/") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, src, parser.SkipObjectResolution|parser.ParseComments)
		if err != nil {
			return fmt.Errorf("parse %s: %w", p, err)
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		all = append(all, scanGoogleREST(fset, f, filepath.ToSlash(rel))...)
		return nil
	})
	return all, err
}

func TestGoogleRESTServicesUseAHardenedHTTPClient(t *testing.T) {
	g := guardrules.Rollout(t)
	sites, err := scanGoogleRESTTree(srcpath.RepoRoot())
	require.NoError(g, err)
	require.NotEmpty(g, sites, "the scan found no Google REST service constructor at all: the scanner is broken, not the tree clean")
	for _, s := range sites {
		if s.Problem != "" {
			g.Errorf("%s:%d: %s: %s; build the service with option.WithHTTPClient(connect.GoogleAPIHTTPClient(ctx, connect.HardenedTransport(), timeout, authOpts...)) (issue #5821), or mark the line `// %s <reason>`",
				s.File, s.Line, s.Call, s.Problem, googleRESTClientMark)
		}
	}
}

// The scanner is green on the compliant shapes and red on the defective ones.
func TestGoogleRESTClientScan_Cases(t *testing.T) {
	const head = "package x\nimport (\n\t\"context\"\n\t\"net/http\"\n\tiam \"google.golang.org/api/iam/v1\"\n\tcreds \"google.golang.org/api/iamcredentials/v1\"\n\t\"google.golang.org/api/option\"\n)\nvar _ = http.DefaultClient\n"
	cases := []struct {
		name, body string
		problem    bool
	}{
		{"default client", "func f(ctx context.Context) { iam.NewService(ctx) }", true},
		{"aliased default client", "func f(ctx context.Context) { creds.NewService(ctx, option.WithEndpoint(\"x\")) }", true},
		{"opaque spread", "func f(ctx context.Context, o []option.ClientOption) { iam.NewService(ctx, o...) }", true},
		{"explicit DefaultClient", "func f(ctx context.Context) { iam.NewService(ctx, option.WithHTTPClient(http.DefaultClient)) }", true},
		{"deprecated New", "func f() { iam.New(&http.Client{}) }", true},
		{"with client", "func f(ctx context.Context, hc *http.Client) { iam.NewService(ctx, option.WithHTTPClient(hc)) }", false},
		{"with client in append spread", "func f(ctx context.Context, hc *http.Client, o []option.ClientOption) { creds.NewService(ctx, append(o, option.WithHTTPClient(hc))...) }", false},
		{"marker line above", "func f(ctx context.Context) {\n\t// google-rest-client-ok: test fixture\n\tiam.NewService(ctx)\n}", false},
		{"empty marker is no marker", "func f(ctx context.Context) {\n\t// google-rest-client-ok:\n\tiam.NewService(ctx)\n}", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "x.go", head+tc.body+"\n", parser.ParseComments)
			require.NoError(t, err)
			sites := scanGoogleREST(fset, f, "x.go")
			require.Len(t, sites, 1, "one constructor call")
			if tc.problem {
				assert.NotEmpty(t, sites[0].Problem)
			} else {
				assert.Empty(t, sites[0].Problem)
			}
		})
	}
}
