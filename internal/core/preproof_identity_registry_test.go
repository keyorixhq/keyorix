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
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// preProofIdentityEntryPoints is the registry of core-family functions that
// resolve an account from an identifier the caller supplies (a username, an
// email, an IdP subject or email, a passkey user handle), keyed
// "<CoreFamilyRel(file)>:<Func>" (ACCOUNT-ORACLE-SWEEP-1,
// INV-CORE-preproof-blocked-account-answers-like-unknown). Rows are added one
// file per core source file by registerPreProofIdentityEntryPoint
// (preproof_identity_entry_<file>_test.go, REGISTRY-ENTRIES.md); this literal
// stays empty.
var preProofIdentityEntryPoints = map[string]preProofIdentityRow{}

// preProofIdentityClass says whether the caller has proved a credential by the
// time the account is resolved.
type preProofIdentityClass string

const (
	// identityPreProof: nothing is proved yet (a login, a self-service reset,
	// an IdP identity matched to a local account by email). Until the
	// credential is proved, the answer for a blocked account (suspended,
	// deprovisioned, SCIM-deactivated, is_active false) must equal the answer
	// for an identifier that names no account. The row names the tests that
	// show it.
	identityPreProof preProofIdentityClass = "pre-proof"
	// identityAfterProof: the caller is already authenticated (an admin
	// session, the SCIM bearer) or holds a single-use secret for this account
	// (an invitation or setup token), so the answer tells it nothing about
	// someone else's account. The row says why.
	identityAfterProof preProofIdentityClass = "after-proof"
)

type preProofIdentityRow struct {
	class preProofIdentityClass
	why   string
	// proofs are Test/Fuzz functions in internal/core or
	// internal/core/coretests that show the pre-proof answer for a blocked
	// account equals the answer for an unknown identifier.
	proofs []string
	// openFix names the open PR that fixes a pre-proof row which still leaks
	// on main; set instead of proofs until it merges.
	openFix string
}

func registerPreProofIdentityEntryPoint(key string, row preProofIdentityRow) {
	if _, dup := preProofIdentityEntryPoints[key]; dup {
		panic("duplicate pre-proof identity entry point " + key)
	}
	preProofIdentityEntryPoints[key] = row
}

// identityLookupCalls are the calls that resolve an account from a
// caller-supplied identifier. Matched by selector name: the storage methods,
// the core methods of the same name, and the WebAuthn port call whose handler
// resolves the discoverable login's user handle.
var identityLookupCalls = map[string]bool{
	"GetUserByUsername":    true,
	"GetUserByEmail":       true,
	"GetUserByExternalID":  true,
	"GetUserBySSOOwner":    true,
	"ValidatePasskeyLogin": true,
}

type preProofIdentityFinding struct{ key, why string }

// checkPreProofIdentityEntryPoints parses files (non-test sources, keyed by
// rel) and tests (test sources whose Test/Fuzz functions a proof may name) and
// returns:
//   - every function that calls an identityLookupCalls selector and has no row;
//   - every row whose function is not declared, or no longer calls one (stale);
//   - every pre-proof row with neither proofs nor openFix, and every proof name
//     that no test file declares;
//   - every after-proof row without a reason, or with proofs/openFix set;
//   - every row with an unknown class.
//
// What it does not see: an account resolved through a lookup that is not in
// identityLookupCalls (GetUser by a numeric id, a token-hash lookup) or
// through a function value. Token and id lookups are left out on purpose: a
// bearer secret is the credential itself, and the passkey handle, the one
// numeric-id lookup an unauthenticated caller steers, is reached through
// ValidatePasskeyLogin, which is listed.
func checkPreProofIdentityEntryPoints(files []string, rel func(string) string, tests []string, rows map[string]preProofIdentityRow) ([]preProofIdentityFinding, error) {
	fset := token.NewFileSet()
	declared := map[string]bool{}
	looksUp := map[string]bool{}
	for _, f := range files {
		af, err := parser.ParseFile(fset, f, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		for _, d := range af.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			key := rel(f) + ":" + fd.Name.Name
			declared[key] = true
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok && identityLookupCalls[sel.Sel.Name] {
						looksUp[key] = true
					}
				}
				return true
			})
		}
	}
	testNames := map[string]bool{}
	for _, f := range tests {
		af, err := parser.ParseFile(fset, f, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		for _, d := range af.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv == nil &&
				(strings.HasPrefix(fd.Name.Name, "Test") || strings.HasPrefix(fd.Name.Name, "Fuzz")) {
				testNames[fd.Name.Name] = true
			}
		}
	}
	var out []preProofIdentityFinding
	for key := range looksUp {
		if _, ok := rows[key]; !ok {
			out = append(out, preProofIdentityFinding{key, "resolves an account from a caller-supplied identifier but has no row: register it as pre-proof (with the test showing a blocked account is answered like an unknown one) or after-proof (with the reason)"})
		}
	}
	for key, row := range rows {
		switch {
		case !declared[key]:
			out = append(out, preProofIdentityFinding{key, "registered but not declared in the scanned files (stale row)"})
			continue
		case !looksUp[key]:
			out = append(out, preProofIdentityFinding{key, "registered but no longer resolves an account from an identifier (stale row)"})
			continue
		}
		switch row.class {
		case identityPreProof:
			if len(row.proofs) == 0 && row.openFix == "" {
				out = append(out, preProofIdentityFinding{key, "pre-proof row names no proof test and no open fix"})
			}
			for _, p := range row.proofs {
				if !testNames[p] {
					out = append(out, preProofIdentityFinding{key, "names proof " + p + ", which no test file declares"})
				}
			}
		case identityAfterProof:
			if strings.TrimSpace(row.why) == "" {
				out = append(out, preProofIdentityFinding{key, "after-proof row without a reason"})
			}
			if len(row.proofs) != 0 || row.openFix != "" {
				out = append(out, preProofIdentityFinding{key, "after-proof row carries proofs or an open fix: make it pre-proof"})
			}
		default:
			out = append(out, preProofIdentityFinding{key, fmt.Sprintf("unknown class %q", row.class)})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].key != out[j].key {
			return out[i].key < out[j].key
		}
		return out[i].why < out[j].why
	})
	return out, nil
}

// preProofProofTestFiles returns the test files a proof may live in: the
// *_test.go files of internal/core and internal/core/coretests.
// dir-listing-ok: lists the TEST files of internal/core and internal/core/coretests where a proof may live, not core's sources
func preProofProofTestFiles(t *testing.T) []string {
	t.Helper()
	root := srcpath.RepoRoot()
	var out []string
	for _, dir := range []string{srcpath.CoreDir, srcpath.CoreDir + "/coretests"} {
		abs := filepath.Join(root, filepath.FromSlash(dir))
		entries, err := os.ReadDir(abs)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), "_test.go") {
				out = append(out, filepath.Join(abs, e.Name()))
			}
		}
	}
	return out
}

// TestEveryIdentityEntryPointIsClassifiedPreProofOrAfter is the registry guard
// of INV-CORE-preproof-blocked-account-answers-like-unknown: every core-family
// function that resolves an account from a caller-supplied identifier has a
// row, and every pre-proof row names a test that exists.
func TestEveryIdentityEntryPointIsClassifiedPreProofOrAfter(t *testing.T) {
	g := guardrules.Rollout(t)
	files, err := srcpath.CoreFamilyGoFiles()
	if err != nil {
		t.Fatal(err)
	}
	if len(preProofIdentityEntryPoints) == 0 {
		t.Fatal("no pre-proof identity entry points registered")
	}
	findings, err := checkPreProofIdentityEntryPoints(files, srcpath.CoreFamilyRel, preProofProofTestFiles(t), preProofIdentityEntryPoints)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		g.Errorf("%s: %s", f.key, f.why)
	}
}

// TestPreProofIdentityGuard_SeesUnclassifiedAndStale pins what the guard
// reports on a hand-built package: an unregistered lookup, a stale row, a
// pre-proof row without proof, a proof that does not exist, an after-proof row
// without a reason; and what it accepts: a pre-proof row with an existing
// proof, one with an open fix, an after-proof row with a reason.
func TestPreProofIdentityGuard_SeesUnclassifiedAndStale(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	src := `package core

func Login(u string)      { _, _ = st.GetUserByUsername(ctx, u) }
func Reset(e string)      { _, _ = st.GetUserByEmail(ctx, e) }
func Link(e string)       { _, _ = st.GetUserByEmail(ctx, e) }
func Admin(e string)      { _, _ = st.GetUserByEmail(ctx, e) }
func NoReason(e string)   { _, _ = st.GetUserByExternalID(ctx, e) }
func NoProof(u string)    { _, _ = st.GetUserByUsername(ctx, u) }
func Missing(u string)    { _, _ = st.GetUserByUsername(ctx, u) }
func Passkey()            { _, _ = rp.ValidatePasskeyLogin(h, sd, p) }
func NoLookupNow(id uint) { _, _ = st.GetUser(ctx, id) }
`
	test := `package core

import "testing"

func TestLoginParity(t *testing.T) {}
func FuzzPasskeyParity(f *testing.F) {}
`
	p := filepath.Join(dir, "x.go")
	tp := filepath.Join(dir, "x_test.go")
	if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tp, []byte(test), 0o600); err != nil {
		t.Fatal(err)
	}
	rows := map[string]preProofIdentityRow{
		"x.go:Login":       {class: identityPreProof, proofs: []string{"TestLoginParity"}},
		"x.go:Link":        {class: identityPreProof, openFix: "#1"},
		"x.go:Admin":       {class: identityAfterProof, why: "admin session"},
		"x.go:NoReason":    {class: identityAfterProof},
		"x.go:NoProof":     {class: identityPreProof},
		"x.go:Missing":     {class: identityPreProof, proofs: []string{"TestGone"}},
		"x.go:Passkey":     {class: identityPreProof, proofs: []string{"FuzzPasskeyParity"}},
		"x.go:NoLookupNow": {class: identityAfterProof, why: "was a lookup"},
		"x.go:Deleted":     {class: identityAfterProof, why: "gone"},
	}
	got, err := checkPreProofIdentityEntryPoints([]string{p}, filepath.Base, []string{tp}, rows)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, f := range got {
		lines = append(lines, f.key+": "+f.why)
	}
	want := []string{
		"x.go:Deleted: registered but not declared in the scanned files (stale row)",
		"x.go:Missing: names proof TestGone, which no test file declares",
		"x.go:NoLookupNow: registered but no longer resolves an account from an identifier (stale row)",
		"x.go:NoProof: pre-proof row names no proof test and no open fix",
		"x.go:NoReason: after-proof row without a reason",
		"x.go:Reset: resolves an account from a caller-supplied identifier but has no row: register it as pre-proof (with the test showing a blocked account is answered like an unknown one) or after-proof (with the reason)",
	}
	if !slices.Equal(lines, want) {
		t.Fatalf("guard findings:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}
