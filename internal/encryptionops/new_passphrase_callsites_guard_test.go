package encryptionops

// KEK-PASSPHRASE-PROMPT-DEC-1 call-site guard (REVIEW-5065-DEEP-1 F1). The confirmation of a
// NEW master passphrase typed at a terminal lives in crypto.ResolvePassphrase, but it only
// runs when the caller labels the source with AsNew(). Dropping that one call brings back the
// lockout bug (one typo re-wraps the DEK under a passphrase nobody knows), and no behavioural
// test here can see it: under `go test` stdin is never a terminal. So this test checks the
// wiring on the syntax tree instead.
//
// What it checks, in every non-test .go file of newPassphraseGuardDirs:
//   - every call crypto.ResolvePassphrase(X, E) whose E names the NEW-passphrase env var
//     (the identifier NewMasterPassphraseEnvVar, the selector encryptionops.NewMasterPassphraseEnvVar
//     or the string literal "KEYORIX_NEW_MASTER_PASSWORD") passes X as a call whose selector is
//     AsNew (src.AsNew()); at least newPassphraseMinSites such calls must exist, so the
//     guard cannot pass on an empty set;
//   - inside each func of currentPassphraseFuncs, every MasterPassphrase(cfg, Y) call passes Y
//     as a call whose selector is AsCurrent, and each listed func exists and has such a call.
//
// What it does not check: a new passphrase resolved through a variable holding the env var
// name, through another env var, or by a helper other than crypto.ResolvePassphrase; files
// outside newPassphraseGuardDirs (a repo-wide rg on 2026-12-03 found the env var used only in
// this package); and the terminal prompt itself, which internal/crypto's
// passphrase_confirm_test.go covers through its seams.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// newPassphraseGuardDirs are the directories scanned, relative to this package.
var newPassphraseGuardDirs = []string{".", "../../server/admin"}

// newPassphraseMinSites is the number of new-passphrase reads known today: ResolveKEKPassphrases
// (rotate-kek) and TargetPassphrase.
const newPassphraseMinSites = 2

// currentPassphraseFuncs are the funcs that read a CURRENT and a NEW passphrase in one run, so
// the current one must be labelled as such.
var currentPassphraseFuncs = []string{"ResolveKEKPassphrases", "ResolveMigrateProviderPassphrases"}

// isSelectorCall reports whether e is a call x.<name>(...).
func isSelectorCall(e ast.Expr, name string) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == name
}

// isNewPassphraseEnvArg reports whether e names the NEW-passphrase env var.
func isNewPassphraseEnvArg(e ast.Expr) bool {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name == "NewMasterPassphraseEnvVar"
	case *ast.SelectorExpr:
		return v.Sel.Name == "NewMasterPassphraseEnvVar"
	case *ast.BasicLit:
		s, err := strconv.Unquote(v.Value)
		return err == nil && s == NewMasterPassphraseEnvVar
	}
	return false
}

// calleeName returns "pkg.Name" for a selector call, "Name" for a plain call, "" otherwise.
func calleeName(call *ast.CallExpr) string {
	switch f := call.Fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		if pkg, ok := f.X.(*ast.Ident); ok {
			return pkg.Name + "." + f.Sel.Name
		}
	}
	return ""
}

func TestNewPassphraseCallSites_UseAsNewAndAsCurrent(t *testing.T) {
	newSites := 0
	currentSeen := map[string]int{}
	for _, dir := range newPassphraseGuardDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("read %s: %v", dir, err)
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			path := filepath.Join(dir, name)
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatalf("parse %s: %v", path, err)
			}
			for _, decl := range f.Decls {
				fd, isFunc := decl.(*ast.FuncDecl)
				funcName := ""
				if isFunc {
					funcName = fd.Name.Name
				}
				ast.Inspect(decl, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					switch calleeName(call) {
					case "crypto.ResolvePassphrase":
						if len(call.Args) == 2 && isNewPassphraseEnvArg(call.Args[1]) {
							newSites++
							if !isSelectorCall(call.Args[0], "AsNew") {
								t.Errorf("%s (%s): crypto.ResolvePassphrase reads the NEW master passphrase from a source not labelled with .AsNew(), so a terminal entry is never confirmed", fset.Position(call.Pos()), funcName)
							}
						}
					case "MasterPassphrase", "encryptionops.MasterPassphrase":
						for _, want := range currentPassphraseFuncs {
							if funcName != want {
								continue
							}
							currentSeen[want]++
							if len(call.Args) != 2 || !isSelectorCall(call.Args[1], "AsCurrent") {
								t.Errorf("%s (%s): MasterPassphrase reads the CURRENT passphrase of a command that also reads a new one; pass the source as .AsCurrent()", fset.Position(call.Pos()), funcName)
							}
						}
					}
					return true
				})
			}
		}
	}
	if newSites < newPassphraseMinSites {
		t.Errorf("found %d crypto.ResolvePassphrase calls for the new master passphrase, want at least %d (ResolveKEKPassphrases, TargetPassphrase): the guard no longer recognises the call form", newSites, newPassphraseMinSites)
	}
	for _, fn := range currentPassphraseFuncs {
		if currentSeen[fn] == 0 {
			t.Errorf("%s: no MasterPassphrase call found; update currentPassphraseFuncs if the func was renamed or now reads the current passphrase differently", fn)
		}
	}
}
