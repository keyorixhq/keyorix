// run_sensitive_env_test.go -- coverage for filterSensitiveEnv, the filter that keeps
// KEYORIX_* credentials out of the child process of `keyorix run`. Before this file no
// test referenced it, so deleting the call in buildChildEnv left the suite green.
package cmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// secretEnvNames is every KEYORIX_* variable the CLI (and the server-side
// KEYORIX_MASTER_PASSWORD that an operator's shell commonly also exports) treats as a
// credential. The CLI names come from
//
//	rg -o 'KEYORIX_[A-Z0-9_]+' cli --glob '!*_test.go'
//
// and TestFilterSensitiveEnv_EveryKeyorixNameTheCLIReadsIsClassified re-derives that
// list from the source on every run, so a new secret variable cannot slip in unlisted.
var secretEnvNames = []string{
	"KEYORIX_TOKEN",
	"KEYORIX_PASSWORD",
	"KEYORIX_INITIAL_PASSWORD",
	"KEYORIX_ADMIN_PASSWORD",
	"KEYORIX_CURRENT_PASSWORD",
	"KEYORIX_NEW_PASSWORD",
	"KEYORIX_BOOTSTRAP_TOKEN",
	"KEYORIX_DYNAMIC_ADMIN_DSN",
	"KEYORIX_MASTER_PASSWORD",
	"KEYORIX_MFA_CODE",
}

func envHasKey(env []string, key string) bool {
	for _, kv := range env {
		if k, _, _ := strings.Cut(kv, "="); k == key {
			return true
		}
	}
	return false
}

func TestFilterSensitiveEnv(t *testing.T) {
	cases := []struct {
		name string
		key  string
		drop bool
	}{
		// the credentials the CLI reads, one row each (exact name, no suffix rule assumed)
		{"CLI token", "KEYORIX_TOKEN", true},
		{"CLI password", "KEYORIX_PASSWORD", true},
		{"initial password", "KEYORIX_INITIAL_PASSWORD", true},
		{"admin password", "KEYORIX_ADMIN_PASSWORD", true},
		{"current password", "KEYORIX_CURRENT_PASSWORD", true},
		{"new password", "KEYORIX_NEW_PASSWORD", true},
		{"bootstrap token", "KEYORIX_BOOTSTRAP_TOKEN", true},
		{"dynamic-secret admin DSN", "KEYORIX_DYNAMIC_ADMIN_DSN", true},
		{"master password", "KEYORIX_MASTER_PASSWORD", true},
		{"one-time MFA code", "KEYORIX_MFA_CODE", true},
		// the MFA code is matched by exact name, not by a _CODE suffix
		{"MFA code FILE path is a path, not the code", "KEYORIX_MFA_CODE_FILE", false},
		{"name that only contains the MFA code name", "KEYORIX_MFA_CODE_DOC", false},
		{"MFA code name with a foreign prefix", "MY_KEYORIX_MFA_CODE", false},
		{"unrelated _CODE name", "KEYORIX_EXIT_CODE", false},
		// every suffix rule, on a name nothing else knows
		{"suffix _TOKEN", "KEYORIX_FUTURE_TOKEN", true},
		{"suffix _PASSWORD", "KEYORIX_FUTURE_PASSWORD", true},
		{"suffix _SECRET", "KEYORIX_FUTURE_SECRET", true},
		{"suffix _API_KEY", "KEYORIX_FUTURE_API_KEY", true},
		{"suffix _DSN", "KEYORIX_FUTURE_DSN", true},
		{"suffix _KEK", "KEYORIX_FUTURE_KEK", true},
		// must pass through
		{"PATH", "PATH", false},
		{"HOME", "HOME", false},
		{"server address", "KEYORIX_SERVER", false},
		{"project", "KEYORIX_PROJECT", false},
		{"CA file path", "KEYORIX_CA_FILE", false},
		{"password FILE path is a path, not the secret", "KEYORIX_PASSWORD_FILE", false},
		{"token FILE path is a path, not the secret", "KEYORIX_TOKEN_FILE", false},
		// the rule is scoped to KEYORIX_*: other tools' tokens are the operator's business
		{"other tool token", "GITHUB_TOKEN", false},
		{"prefix only elsewhere in name", "XKEYORIX_TOKEN", false},
		// POSIX environment names are case-sensitive and the filter does not claim otherwise:
		// a lower-case name is a different variable that no Keyorix code reads.
		{"lower-case name is a different variable", "keyorix_token", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := []string{"A=1", c.key + "=value-with=equals", "Z=2"}
			got := filterSensitiveEnv(in)
			if has := envHasKey(got, c.key); has == c.drop {
				t.Fatalf("filterSensitiveEnv kept=%v for %q, want kept=%v", has, c.key, !c.drop)
			}
			if !envHasKey(got, "A") || !envHasKey(got, "Z") {
				t.Fatalf("unrelated variables were lost: %v", got)
			}
		})
	}

	t.Run("entry without equals sign and empty input", func(t *testing.T) {
		if got := filterSensitiveEnv(nil); len(got) != 0 {
			t.Fatalf("nil input: got %v", got)
		}
		got := filterSensitiveEnv([]string{"KEYORIX_TOKEN", "BARE"})
		if envHasKey(got, "KEYORIX_TOKEN") || !envHasKey(got, "BARE") {
			t.Fatalf("a bare name must be classified by its name: %v", got)
		}
	})
}

// TestFilterSensitiveEnv_ChildProcessLacksSecrets drives the production path (buildChildEnv
// through execChild) with a real child process running `env`, and checks what the child
// actually received. Deleting the filterSensitiveEnv call in buildChildEnv turns it red.
func TestFilterSensitiveEnv_ChildProcessLacksSecrets(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX env(1)")
	}
	if _, err := exec.LookPath("env"); err != nil {
		t.Skipf("no env(1) on PATH: %v", err)
	}
	const sentinelKey, sentinelVal = "KEYORIX_TEST_PASSTHROUGH_MARKER", "visible-to-child"
	t.Setenv(sentinelKey, sentinelVal)
	values := map[string]string{}
	for _, name := range secretEnvNames {
		v := "s3cret-value-of-" + name
		values[name] = v
		t.Setenv(name, v)
	}

	for _, cleanEnv := range []bool{false, true} {
		name := "inherited-env"
		if cleanEnv {
			name = "clean-env"
		}
		t.Run(name, func(t *testing.T) {
			out := runEnvChild(t, cleanEnv)
			for _, kv := range out {
				k, v, _ := strings.Cut(kv, "=")
				for secName, secVal := range values {
					if k == secName {
						t.Errorf("child inherited %s", secName)
					}
					if strings.Contains(v, secVal) {
						t.Errorf("child environment carries the value of %s under %s", secName, k)
					}
				}
			}
			if !envHasKey(out, "PATH") {
				t.Error("child lost PATH")
			}
			if cleanEnv {
				if envHasKey(out, sentinelKey) {
					t.Errorf("--clean-env child inherited %s", sentinelKey)
				}
			} else if !envHasKey(out, sentinelKey) {
				t.Errorf("child lost the non-secret %s: the filter is dropping too much", sentinelKey)
			}
		})
	}
}

// runEnvChild executes `env` through execChild and returns the child's environment.
func runEnvChild(t *testing.T, cleanEnv bool) []string {
	t.Helper()
	f, err := os.Create(filepath.Join(t.TempDir(), "child-env.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	orig := os.Stdout
	os.Stdout = f
	defer func() { os.Stdout = orig }()

	if err := execChild([]string{"env"}, nil, nil, cleanEnv); err != nil {
		t.Fatalf("execChild: %v", err)
	}
	os.Stdout = orig
	raw, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(raw)), "\n")
}

// unfilteredKeyorixNames are KEYORIX_* names the CLI reads that filterSensitiveEnv lets
// through, each with the reason. Anything not here and not filtered fails the derive test.
var unfilteredKeyorixNames = map[string]string{
	"KEYORIX_SERVER":                      "server URL, not a credential",
	"KEYORIX_PROJECT":                     "project selector",
	"KEYORIX_CA_FILE":                     "path to a CA bundle",
	"KEYORIX_CA_FINGERPRINT":              "public certificate pin",
	"KEYORIX_DEBUG":                       "log switch",
	"KEYORIX_ALLOW_INSECURE_SECRET_FLAGS": "policy switch",
	"KEYORIX_NO_RETRY":                    "behaviour switch (wait-and-retry off), not a credential",
	"KEYORIX_TOKEN_FILE":                  "path holding the token",
	"KEYORIX_PASSWORD_FILE":               "path holding the password",
	"KEYORIX_INITIAL_PASSWORD_FILE":       "path holding the password",
	"KEYORIX_ADMIN_PASSWORD_FILE":         "path holding the password",
	"KEYORIX_CURRENT_PASSWORD_FILE":       "path holding the password",
	"KEYORIX_NEW_PASSWORD_FILE":           "path holding the password",
	"KEYORIX_BOOTSTRAP_TOKEN_FILE":        "path holding the token",
	"KEYORIX_MFA_CODE_FILE":               "path holding the code",
}

// TestFilterSensitiveEnv_EveryKeyorixNameTheCLIReadsIsClassified derives the variable
// names from the CLI sources, so a new KEYORIX_* credential must either be filtered or be
// consciously added to unfilteredKeyorixNames.
func TestFilterSensitiveEnv_EveryKeyorixNameTheCLIReadsIsClassified(t *testing.T) {
	re := regexp.MustCompile(`KEYORIX_[A-Z0-9_]*[A-Z0-9]`)
	found := map[string]bool{}
	for _, dir := range []string{".", "../internal"} {
		err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			src, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, m := range re.FindAll(src, -1) {
				found[string(m)] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(found) < 10 {
		t.Fatalf("derived only %d KEYORIX_ names; the source scan is broken", len(found))
	}
	for name := range found {
		filtered := isSensitiveKeyorixEnv(name)
		reason, listed := unfilteredKeyorixNames[name]
		switch {
		case filtered && listed:
			t.Errorf("%s is filtered but still listed as unfiltered (%s): remove the row", name, reason)
		case !filtered && !listed:
			t.Errorf("%s is read by the CLI, is not filtered and has no row in unfilteredKeyorixNames: decide whether it is a credential", name)
		}
	}
	for _, name := range secretEnvNames {
		if !isSensitiveKeyorixEnv(name) {
			t.Errorf("%s must be filtered", name)
		}
	}
}
