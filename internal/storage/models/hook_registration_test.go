// hook_registration_test.go — GORM must register every lifecycle hook our
// models implement. GORM finds hooks by reflection while it parses a model
// (schema.ParseWithSpecialTableName), not through the compiler, so a change
// in how it looks them up (or a linker that dropped the method) loses the
// BeforeSave UTC normalization silently: the hooks' own unit tests call them
// directly and keep passing. These tests check the parsed schema instead.
package models

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models/hookcheck"
)

// gormHookNames is GORM's callbackTypes set (gorm.io/gorm/schema).
var gormHookNames = []string{
	"BeforeCreate", "BeforeUpdate", "AfterCreate", "AfterUpdate",
	"BeforeSave", "AfterSave", "BeforeDelete", "AfterDelete", "AfterFind",
}

// hookMethodsFromSource returns receiver type name -> hook method names, read
// from the package's own non-test source files, so a newly added hook or model
// is picked up without editing a list here.
func hookMethodsFromSource(t *testing.T) map[string][]string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	fset := token.NewFileSet()
	out := map[string][]string{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, parser.SkipObjectResolution)
		require.NoError(t, err)
		for _, d := range file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || len(fn.Recv.List) != 1 || !slices.Contains(gormHookNames, fn.Name.Name) {
				continue
			}
			recv := fn.Recv.List[0].Type
			if star, ok := recv.(*ast.StarExpr); ok {
				recv = star.X
			}
			id, ok := recv.(*ast.Ident)
			if !ok {
				continue
			}
			out[id.Name] = append(out[id.Name], fn.Name.Name)
		}
	}
	return out
}

// TestHookRegistration_EveryHookedModelIsRegistered: every type in this
// package that declares a GORM hook method is in AllTestModels, and for every
// model there, the hooks GORM's schema parser registers are exactly the hooks
// the model implements.
func TestHookRegistration_EveryHookedModelIsRegistered(t *testing.T) {
	fromSource := hookMethodsFromSource(t)
	require.NotEmpty(t, fromSource, "no hook method found in the package source; the scan is broken")

	byName := map[string]any{}
	for _, m := range AllTestModels() {
		byName[reflect.TypeOf(m).Elem().Name()] = m
	}
	for typ, hooks := range fromSource {
		_, ok := byName[typ]
		require.True(t, ok, "%s declares GORM hook(s) %v but is not in AllTestModels, so no test checks that GORM registers them", typ, hooks)
	}

	res, err := hookcheck.Check(AllTestModels())
	require.NoError(t, err)
	registered := map[string][]string{}
	for _, r := range res {
		registered[strings.TrimPrefix(r.Model, "*models.")] = r.Registered
	}
	for typ, hooks := range fromSource {
		want := slices.Clone(hooks)
		got := slices.Clone(registered[typ])
		slices.Sort(want)
		slices.Sort(got)
		require.Equal(t, want, got, "%s: hook methods in the source vs hooks GORM registered", typ)
	}
}

// TestHookRegistration_ReleaseBuild builds hookcheck/cmd the way a release is
// built (CGO_ENABLED=0 -trimpath -ldflags "-s -w", the gRPC tag the server
// ships with) and runs it: in a stripped, dead-code-eliminated binary a method
// reached only through reflection can be dropped, which a normal test binary
// never shows.
func TestHookRegistration_ReleaseBuild(t *testing.T) {
	goBin, err := exec.LookPath("go")
	require.NoError(t, err, "the go toolchain must be on PATH to build the release-flag hook check")
	bin := filepath.Join(t.TempDir(), "hookcheck")
	build := exec.Command(goBin, "build", "-trimpath", "-tags", "grpcnotrace", "-ldflags", "-s -w", "-o", bin, "./hookcheck/cmd")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	out, err := build.CombinedOutput()
	require.NoError(t, err, "go build hookcheck/cmd: %s", out)

	out, err = exec.Command(bin).CombinedOutput()
	require.NoError(t, err, "hookcheck in a release-flag build:\n%s", out)
	require.Contains(t, string(out), "hookcheck: ok")
}
