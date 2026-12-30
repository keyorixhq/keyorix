package config

// ADMIN-KEYWRITERS-1 item 3: a config file that starts with more than one
// UTF-8 byte-order mark is refused by every reader of the file, before it is
// decoded; one leading mark still loads.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// testBOM is written out here, not taken from the package, so this file
// compiles against the commit before the refusal and fails there on the effect.
const testBOM = "\xef\xbb\xbf"

const bomPlainBody = "environment: production\n"

// bomCommentedBody: with one leading mark, the comments stay comments.
const bomCommentedBody = "environment: production\n#security:\n#  require_mfa: false\n"

func writeBOMConfig(t *testing.T, marks int, body string) (string, []byte) {
	t.Helper()
	data := []byte(strings.Repeat(testBOM, marks) + body)
	p := filepath.Join(t.TempDir(), "keyorix.yaml")
	require.NoError(t, os.WriteFile(p, data, 0o600))
	return p, data
}

func TestConfigReaders_RefuseRepeatedLeadingBOM(t *testing.T) {
	for _, marks := range []int{2, 3} {
		t.Run(strings.Repeat("BOM", marks), func(t *testing.T) {
			p, data := writeBOMConfig(t, marks, bomPlainBody)

			cfg, err := Load(p)
			require.Nil(t, cfg, "no config is returned for a refused file")
			require.ErrorContains(t, err, "byte-order marks")
			require.ErrorContains(t, err, p)

			_, err = ExplicitlySetPaths(p)
			require.ErrorContains(t, err, "byte-order marks")

			err = SaveFields(p, map[string]any{"environment": "staging"})
			require.ErrorContains(t, err, "byte-order marks")
			got, rerr := os.ReadFile(p)
			require.NoError(t, rerr)
			require.Equal(t, data, got, "SaveFields must not write the file back")
		})
	}
}

// One leading mark is what an editor's "UTF-8 with BOM" writes: it still
// loads, and the commented-out lines stay comments.
func TestConfigLoad_SingleLeadingBOMStillLoads(t *testing.T) {
	p, _ := writeBOMConfig(t, 1, bomCommentedBody)
	cfg, err := Load(p)
	require.NoError(t, err)
	require.Equal(t, "production", cfg.Environment)
	require.True(t, cfg.Security.RequireMFA)
	require.True(t, cfg.Security.RequireMFAImplicitDefault, "the commented-out require_mfa must stay a comment")

	explicit, err := ExplicitlySetPaths(p)
	require.NoError(t, err)
	require.False(t, explicit["security.require_mfa"])

	require.NoError(t, SaveFields(p, map[string]any{"environment": "staging"}))
	cfg, err = Load(p)
	require.NoError(t, err)
	require.Equal(t, "staging", cfg.Environment)
}

// TestConfigFileReads_RefuseRepeatedLeadingBOM: every function of this
// package that reads a file with securefiles.SafeReadFile (the config-file
// reads) calls refuseRepeatedLeadingBOM after the read. Source order in the
// same function, not control flow; a read through another primitive is not
// seen.
func TestConfigFileReads_RefuseRepeatedLeadingBOM(t *testing.T) {
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	reads := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, 0)
		require.NoError(t, err)
		for _, d := range file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			var readAt, refuseAt token.Pos
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch fun := call.Fun.(type) {
				case *ast.SelectorExpr:
					if x, ok := fun.X.(*ast.Ident); ok && x.Name == "securefiles" && fun.Sel.Name == "SafeReadFile" && readAt == token.NoPos {
						readAt = call.Pos()
					}
				case *ast.Ident:
					if fun.Name == "refuseRepeatedLeadingBOM" && refuseAt == token.NoPos && readAt != token.NoPos {
						refuseAt = call.Pos()
					}
				}
				return true
			})
			if readAt == token.NoPos {
				continue
			}
			reads++
			if refuseAt == token.NoPos {
				t.Errorf("%s reads a file at %s without calling refuseRepeatedLeadingBOM after it: a config file with "+
					"repeated leading byte-order marks is decoded instead of refused",
					fn.Name.Name, fset.Position(readAt))
			}
		}
	}
	require.GreaterOrEqual(t, reads, 3, "the scan must see Load, ExplicitlySetPaths and SaveFields")
}
