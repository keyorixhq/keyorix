// session_insert_audited_guard_test.go — MINT-TAILS-1 item 2, the class guard for
// INV-CORE-session-insert-audited.
//
// The defect class: a production path that creates a session without the audited
// mint. Every sign-in commits its session together with its audit rows in ONE
// withAuditedMutation (#4718, AUDIT-FAILCLOSED-LOGIN-1; the password, MFA and
// WebAuthn logins through insertAuditedSession, impersonation through
// createImpersonationSession, the setup consume and invitation accept in their own
// transaction). The non-transactional insert (createSession, under mintSessionWith)
// writes no audit row; it lost its last production caller when the invitation
// accept moved into its transaction (AUDIT-INVENTORY-REPRO-1) and its wrapper
// mintLoginSession was deleted (MINT-TAILS-1). A new caller would mint a session
// with no auth.* row in the same commit.
//
// Rule, derived from the code (no list of function names): scan every non-test Go
// file of the repository. Each call of a method named CreateSession is
//   - audited when it sits inside a function literal handed to withAuditedMutation;
//   - a forwarding wrapper when the enclosing method is itself named CreateSession;
//   - otherwise a raw insert: its enclosing function is a raw minter.
//
// Raw minters are closed over references within their package directory (a
// function that calls, or takes the value of, a raw minter is one too). The guard
// fails when that set holds an exported function, main or init: a raw insert is
// then reachable from production. Unexported, unreferenced minters (the test-only
// mintSessionWith chain) pass.
//
// WHAT IT DOES NOT SEE: names are matched bare, per directory, so a reference to an
// unrelated identifier that shares a minter's name over-approximates (fails loud,
// never silent); a raw minter reached only through an interface method of an
// unexported type, or through a func value built in another package, is invisible;
// a literal handed to withAuditedMutation is trusted to write its audit rows
// (the login audit tests prove those); RotateSession
// (the refresh rotation, commit-aware via sessionWriteLanded) is not in scope.
package guards

import (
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

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

const (
	sessionInsertMethod  = "CreateSession"
	sessionAuditedTxCall = "withAuditedMutation"
)

// sessionInsertSkipDirs are directories that hold no production Go source of this
// module's binaries (or none at all).
var sessionInsertSkipDirs = map[string]bool{
	".git": true, "vendor": true, "node_modules": true, "testdata": true,
	"web": true, ".scratch": true, "tmp": true, "bin": true, ".claude": true,
}

type sessionMinter struct {
	pos  string // file:line of the declaration
	via  string // the raw insert site, or the minter this one references
	name string
}

// sessionInsertViolations scans root and returns one finding per exported (or
// entry-point) function that reaches a raw session insert, plus the number of
// non-wrapper CreateSession call sites and of raw minters seen.
func sessionInsertViolations(t *testing.T, root string) (out []string, sites, minters int) {
	t.Helper()
	byDir := map[string][]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && sessionInsertSkipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
			byDir[filepath.Dir(path)] = append(byDir[filepath.Dir(path)], path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	dirs := make([]string, 0, len(byDir))
	for d := range byDir {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	fset := token.NewFileSet()
	for _, dir := range dirs {
		var decls []*ast.FuncDecl
		for _, path := range byDir[dir] {
			src, err := os.ReadFile(path) // #nosec G304 -- walk of the repository's own tree
			if err != nil {
				t.Fatalf("read %s: %v", path, err)
			}
			f, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
			if err != nil {
				t.Fatalf("parse %s: %v", path, err)
			}
			for _, decl := range f.Decls {
				if fd, ok := decl.(*ast.FuncDecl); ok && fd.Body != nil {
					decls = append(decls, fd)
				}
			}
		}
		at := func(p token.Pos) string {
			pp := fset.Position(p)
			rel, err := filepath.Rel(root, pp.Filename)
			if err != nil {
				rel = pp.Filename
			}
			return filepath.ToSlash(rel) + ":" + strconv.Itoa(pp.Line)
		}
		raw := map[string]*sessionMinter{}
		for _, fd := range decls {
			if fd.Name.Name == sessionInsertMethod {
				continue // a storage wrapper forwarding its own CreateSession
			}
			for _, pos := range rawSessionInserts(fd.Body) {
				sites++
				if pos.raw && raw[fd.Name.Name] == nil {
					raw[fd.Name.Name] = &sessionMinter{pos: at(fd.Pos()), via: "raw CreateSession at " + at(pos.pos), name: fd.Name.Name}
				}
			}
		}
		// Close over references within the directory.
		for changed := len(raw) > 0; changed; {
			changed = false
			for _, fd := range decls {
				if raw[fd.Name.Name] != nil {
					continue
				}
				if hit := referencedName(fd.Body, raw); hit != "" {
					raw[fd.Name.Name] = &sessionMinter{pos: at(fd.Pos()), via: hit, name: fd.Name.Name}
					changed = true
				}
			}
		}
		minters += len(raw)
		for name, m := range raw {
			if ast.IsExported(name) || name == "main" || name == "init" {
				out = append(out, m.pos+" "+name+" reaches a session insert outside "+sessionAuditedTxCall+
					" ("+sessionMinterChain(raw, m)+"): insert the session in a "+sessionAuditedTxCall+
					" callback with its audit rows (insertAuditedSession / mintAuditedLoginSession, INV-CORE-session-insert-audited)")
			}
		}
	}
	sort.Strings(out)
	return out, sites, minters
}

type sessionInsertSite struct {
	pos token.Pos
	raw bool
}

// rawSessionInserts lists the CreateSession calls in body; raw is false for one
// inside a function literal handed to withAuditedMutation.
func rawSessionInserts(body *ast.BlockStmt) []sessionInsertSite {
	var out []sessionInsertSite
	audited := map[*ast.FuncLit]bool{}
	depth := 0 // enclosing audited literals
	var walk func(n ast.Node) bool
	walk = func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			if audited[x] {
				depth++
				ast.Inspect(x.Body, walk)
				depth--
				return false
			}
		case *ast.CallExpr:
			switch purgeCalleeName(x.Fun) {
			case sessionAuditedTxCall:
				for _, a := range x.Args {
					if lit, ok := a.(*ast.FuncLit); ok {
						audited[lit] = true
					}
				}
			case sessionInsertMethod:
				out = append(out, sessionInsertSite{pos: x.Pos(), raw: depth == 0})
			}
		}
		return true
	}
	ast.Inspect(body, walk)
	return out
}

// referencedName returns the first name of set that body references, as a bare
// identifier or a selector's field, or "".
func referencedName(body *ast.BlockStmt, set map[string]*sessionMinter) string {
	hit := ""
	ast.Inspect(body, func(n ast.Node) bool {
		if hit != "" {
			return false
		}
		var name string
		switch x := n.(type) {
		case *ast.Ident:
			name = x.Name
		case *ast.SelectorExpr:
			name = x.Sel.Name
		default:
			return true
		}
		if set[name] != nil {
			hit = name
		}
		return true
	})
	return hit
}

func sessionMinterChain(raw map[string]*sessionMinter, m *sessionMinter) string {
	parts := []string{m.name}
	seen := map[string]bool{m.name: true}
	for cur := m; ; {
		next := raw[cur.via]
		if next == nil || seen[next.name] {
			return strings.Join(parts, " -> ") + " -> " + cur.via
		}
		parts = append(parts, next.name)
		seen[next.name] = true
		cur = next
	}
}

func TestSessionInserts_AuditedOrUnreachable(t *testing.T) {
	g := guardrules.Rollout(t)
	violations, sites, minters := sessionInsertViolations(t, srcpath.RepoRoot())
	if sites == 0 {
		g.Errorf("no %s call found outside forwarding wrappers: the scan lost its subject", sessionInsertMethod)
	}
	for _, v := range violations {
		g.Errorf("%s", v)
	}
	t.Logf("scanned: %d session insert site(s); %d unexported function(s) reach a raw insert and none of them is reachable from an exported one", sites, minters-len(violations))
}

// TestSessionInserts_GuardFiresOnPlantedViolations is the red half on a synthetic
// tree: an audited insert, a forwarding wrapper and an unexported raw chain pass;
// an exported raw insert, an exported function reaching a raw chain, a raw insert
// in a literal handed to WithTransaction (no audit), a method value of a raw minter
// and main reaching one fail.
func TestSessionInserts_GuardFiresOnPlantedViolations(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"core/ok.go": `package core
func (c *KeyorixCore) insertAudited(ctx context.Context) error {
	return c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		if true {
			_, err := tx.CreateSession(ctx, row)
			return err
		}
		return nil
	})
}
func (c *KeyorixCore) Login(ctx context.Context) error { return c.insertAudited(ctx) }
func (w *wrap) CreateSession(ctx context.Context, s *models.Session) (*models.Session, error) {
	return w.next.CreateSession(ctx, s)
}
func (c *KeyorixCore) createRaw(ctx context.Context) { c.storage.CreateSession(ctx, row) }
func (c *KeyorixCore) mintRaw(ctx context.Context)   { c.createRaw(ctx) }
`,
		"core/bad.go": `package core
func (c *KeyorixCore) ExportedRaw(ctx context.Context) { c.storage.CreateSession(ctx, row) }
func (c *KeyorixCore) SignIn(ctx context.Context)      { c.mintRaw(ctx) }
func (c *KeyorixCore) txNoAudit(ctx context.Context) error {
	return c.storage.WithTransaction(ctx, func(tx storage.Storage) error {
		_, err := tx.CreateSession(ctx, row)
		return err
	})
}
func (c *KeyorixCore) Register(r router) { r.Handle(c.txNoAudit) }
`,
		"cmd/x/main.go": `package main
func mint(st storage.Storage) { st.CreateSession(ctx, row) }
func main() { mint(nil) }
`,
	})
	violations, sites, minters := sessionInsertViolations(t, root)
	if sites != 5 {
		t.Errorf("sites = %d, want 5 (the wrapper's forwarding call is not a site)", sites)
	}
	if minters != 8 {
		t.Errorf("raw minters = %d, want 8: %v", minters, violations)
	}
	want := map[string]string{
		"main":        "main -> mint -> raw CreateSession at cmd/x/main.go:",
		"ExportedRaw": "ExportedRaw -> raw CreateSession at core/bad.go:",
		"SignIn":      "SignIn -> mintRaw -> createRaw -> raw CreateSession at core/ok.go:",
		"Register":    "Register -> txNoAudit -> raw CreateSession at core/bad.go:",
	}
	if len(violations) != len(want) {
		t.Fatalf("want %d violations, got %d:\n%s", len(want), len(violations), strings.Join(violations, "\n"))
	}
	for name, chain := range want {
		found := false
		for _, v := range violations {
			if strings.Contains(v, " "+name+" reaches") && strings.Contains(v, "("+chain) {
				found = true
			}
		}
		if !found {
			t.Errorf("no finding names %s with the chain %q:\n%s", name, chain, strings.Join(violations, "\n"))
		}
	}
}

// TestSessionInserts_GuardFiresOnPlantedRawInsertInCopyOfCore is the red half on
// the real code: a copy of the core family's production files is green, and the
// same copy with one planted raw CreateSession reachable from an exported
// function is red, naming it.
func TestSessionInserts_GuardFiresOnPlantedRawInsertInCopyOfCore(t *testing.T) {
	repo := srcpath.RepoRoot()
	root := t.TempDir()
	files := map[string]string{}
	for _, p := range coreFamilySources(t) {
		rel, err := filepath.Rel(repo, p)
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(p) // #nosec G304 -- the repository's own sources
		if err != nil {
			t.Fatal(err)
		}
		files[filepath.ToSlash(rel)] = string(b)
	}
	writeTree(t, root, files)
	clean, sites, _ := sessionInsertViolations(t, root)
	if len(clean) != 0 || sites == 0 {
		t.Fatalf("calibration: the unmodified copy must be green with sites seen; sites=%d violations:\n%s", sites, strings.Join(clean, "\n"))
	}
	writeTree(t, root, map[string]string{"internal/core/zz_planted.go": `package core

import "context"

// PlantedSignIn mints a session the way the deleted mintLoginSession did.
func (c *KeyorixCore) PlantedSignIn(ctx context.Context, userID uint) error {
	row, err := c.newSessionRow(userID, "ua", "192.0.2.1", false)
	if err != nil {
		return err
	}
	_, err = c.storage.CreateSession(ctx, row)
	return err
}
`})
	violations, _, _ := sessionInsertViolations(t, root)
	if len(violations) != 1 || !strings.Contains(violations[0], " PlantedSignIn reaches a session insert outside withAuditedMutation") {
		t.Fatalf("want exactly one finding naming PlantedSignIn, got:\n%s", strings.Join(violations, "\n"))
	}

	// The same plant through the existing unaudited chain: an exported caller of
	// mintSessionWith.
	writeTree(t, root, map[string]string{"internal/core/zz_planted.go": `package core

import "context"

func (c *KeyorixCore) PlantedViaMint(ctx context.Context, userID uint) error {
	_, err := c.mintSessionWith(ctx, userID, "ua", "192.0.2.1", false)
	return err
}
`})
	violations, _, _ = sessionInsertViolations(t, root)
	if len(violations) != 1 || !strings.Contains(violations[0], "PlantedViaMint -> mintSessionWith -> createSession -> raw CreateSession at internal/core/session_undelivered.go:") {
		t.Fatalf("want exactly one finding with the chain through mintSessionWith, got:\n%s", strings.Join(violations, "\n"))
	}
}
