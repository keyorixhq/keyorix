package cmd

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/pkg/trust"
)

var (
	makeAssignRE = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\s*(?:\?|:)?=(.*)$`)
	makeVarRefRE = regexp.MustCompile(`\$\(([A-Za-z_][A-Za-z0-9_]*)\)`)
)

// parseMakeVars reads the plain `NAME=value`, `NAME?=value` and `NAME:=value` lines of a
// Makefile. Recipe lines (tab-indented) and anything else are skipped. A `?=` line does not
// override an earlier definition, matching make's behaviour with an unset environment.
func parseMakeVars(t *testing.T, path string) map[string]string {
	t.Helper()
	src, err := os.ReadFile(path) // #nosec G304 -- fixed test path
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	vars := map[string]string{}
	for line := range strings.SplitSeq(string(src), "\n") {
		m := makeAssignRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		if strings.Contains(line, "?=") {
			if _, ok := vars[m[1]]; ok {
				continue
			}
		}
		vars[m[1]] = strings.TrimSpace(m[2])
	}
	return vars
}

// expandMakeVar resolves $(NAME) references recursively. Unknown references (for example
// $(shell ...) or $(CURDIR)) are left as they are.
func expandMakeVar(vars map[string]string, name string, depth int) string {
	val := vars[name]
	if depth > 10 {
		return val
	}
	return makeVarRefRE.ReplaceAllStringFunc(val, func(ref string) string {
		inner := makeVarRefRE.FindStringSubmatch(ref)[1]
		if _, ok := vars[inner]; !ok {
			return ref
		}
		return expandMakeVar(vars, inner, depth+1)
	})
}

// TestMakefileCLILdflagsCarryTrustKeys is the regression guard for #4890: CLI_LDFLAGS (used
// by build-cli) and CLI_RELEASE_LDFLAGS (used by `make release`, i.e. the shipped CLI) must
// embed TRUST_UPDATE_KEYS / TRUST_LICENSE_KEYS into pkg/trust. The CLI hosts
// `bundle verify|import` and `license install|status`, which verify through
// trust.DefaultRegistry(); without these -X flags the shipped CLI trusts no key at all.
//
// The package path comes from the compiler (reflect), the key values are overridden with
// markers so the test also proves each flag is wired to the right make variable. It reads
// the Makefile text only; it does not run make or build anything.
func TestMakefileCLILdflagsCarryTrustKeys(t *testing.T) {
	pkgPath := reflect.TypeFor[trust.Purpose]().PkgPath()
	vars := parseMakeVars(t, filepath.Join("..", "..", "Makefile"))
	for _, name := range []string{"CLI_LDFLAGS", "CLI_RELEASE_LDFLAGS", "TRUST_UPDATE_KEYS", "TRUST_LICENSE_KEYS"} {
		if _, ok := vars[name]; !ok {
			t.Fatalf("Makefile no longer defines %s", name)
		}
	}
	// #4889: the default comes only from the committed public-key files (deploy/trust/*.pub),
	// never from a key literal in the Makefile.
	for _, v := range []string{"TRUST_UPDATE_KEYS", "TRUST_LICENSE_KEYS"} {
		want := "$(shell sh scripts/release/trust-keys.sh spec '$(" + v + "_FILE)')"
		if got := vars[v]; got != want {
			t.Fatalf("%s must default to the key file (%s), got %q", v, want, got)
		}
	}

	vars["TRUST_UPDATE_KEYS"] = "upd-test=UPDMARKER"
	vars["TRUST_LICENSE_KEYS"] = "lic-test=LICMARKER"
	for _, name := range []string{"CLI_LDFLAGS", "CLI_RELEASE_LDFLAGS"} {
		got := expandMakeVar(vars, name, 0)
		for _, want := range []string{
			"-X " + pkgPath + ".updateKeysB64=upd-test=UPDMARKER",
			"-X " + pkgPath + ".licenseKeysB64=lic-test=LICMARKER",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("Makefile %s lacks %q (expanded: %s)", name, want, got)
			}
		}
	}
}

// TestParseMakeVars_Expansion checks the helper on a known-good and a known-bad Makefile
// shape, so the guard above is not vacuous.
func TestParseMakeVars_Expansion(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.mk")
	bad := filepath.Join(dir, "bad.mk")
	if err := os.WriteFile(good, []byte("K?=\nT=-X p.a=$(K)\nC=-ldflags \"-X v=$(VERSION) $(T)\"\nbuild:\n\techo $(C)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bad, []byte("K?=\nT=-X p.a=$(K)\nC=-ldflags \"-X v=$(VERSION)\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	vars := parseMakeVars(t, good)
	vars["K"] = "x"
	if got := expandMakeVar(vars, "C", 0); got != `-ldflags "-X v=$(VERSION) -X p.a=x"` {
		t.Fatalf("good expansion = %q", got)
	}
	vars = parseMakeVars(t, bad)
	vars["K"] = "x"
	if got := expandMakeVar(vars, "C", 0); strings.Contains(got, "p.a=") {
		t.Fatalf("bad Makefile unexpectedly carries the flag: %q", got)
	}
}
