package configspace

import (
	"strings"
	"testing"
)

// TestLeaksCanary pins the I4 oracle: a canary echoed as an unknown key name is tolerated,
// a canary in any other part of an error text is a leak (watched red when the regexp was
// widened to swallow the whole message, and when the helper always returned false).
func TestLeaksCanary(t *testing.T) {
	cases := []struct {
		name    string
		verdict string
		want    bool
	}{
		{"no canary", "load: failed to unmarshal config", false},
		{"unknown key echo", `load: yaml: line 1: unknown key "` + fuzzCanary + `" at the top level of the file`, false},
		{"yaml field echo", "load: failed to unmarshal config: yaml: unmarshal errors:\n  line 1: field " + fuzzCanary + " not found in type config.Config", false},
		{"canary in a value", `validate: storage.database.dsn: invalid "postgres://k:` + fuzzCanary + `@h/db"`, true},
		{"canary after an unknown key echo", `unknown key "x" ... ` + fuzzCanary, true},
		{"key echo and value", `unknown key "` + fuzzCanary + `" ... token ` + fuzzCanary, true},
		{"quoted but not an unknown-key message", `bad value "` + fuzzCanary + `"`, true},
		{"yaml field echo, key with ';'", "load: yaml: construct errors: line 1: field ;" + fuzzCanary + " 0 not found in type config.Config", false},
		{"yaml field echo, key with '; '", "load: yaml: construct errors: line 1: field a; " + fuzzCanary + " not found in type config.Config", false},
		{"value echo after a ';' key echo", "load: yaml: construct errors: line 1: field ;x not found in type config.Config; line 2: cannot construct !!str `" + fuzzCanary + "` into int", true},
		{"value echo between two ';' key echoes", "load: yaml: construct errors: line 1: field ;a not found in type config.Config; line 2: cannot construct !!str `" + fuzzCanary + "` into int; line 3: field ;b not found in type config.Config", true},
		{"value echo between an 'already set' entry and a key echo", "load: yaml: construct errors: line 1: field storage already set in type config.Config; line 2: cannot construct !!str `" + fuzzCanary + "` into int; line 3: field a b not found in type config.Config", true},
		{"value text that looks like a field echo", "load: yaml: construct errors: line 3: cannot construct !!str `line 9: field " + fuzzCanary + "` into int; line 4: field a b not found in type config.Config", true},
		{"value echo mentioning a field", "load: yaml: construct errors: line 2: cannot construct !!str `" + fuzzCanary + "` into field; line 3: field b not found in type config.Config", true},
	}
	for _, c := range cases {
		if got := leaksCanary(c.verdict); got != c.want {
			t.Errorf("%s: leaksCanary = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestLeaksCanary_SemicolonKeyFromRealLoader drives the real loader with a top-level key that
// carries the canary and a ';' (a key name, not a secret value) and requires the oracle to
// mask the echo, also when ';' keys sit around a joined construct error.
func TestLeaksCanary_SemicolonKeyFromRealLoader(t *testing.T) {
	verdict, cfg := loadAndValidate(t, ";"+fuzzCanary+" 0:")
	if cfg != nil || !strings.Contains(verdict, ";"+fuzzCanary) || !strings.Contains(verdict, "not found in type") {
		t.Fatalf("premise: want a strict-decode key echo carrying ';' and the canary, got %q", verdict)
	}
	if leaksCanary(verdict) || i4Leak(verdict, []byte(";"+fuzzCanary+" 0:"), false) {
		t.Fatalf("key-name echo with ';' flagged as a leak: %s", verdict)
	}
	verdict, _ = loadAndValidate(t, "a;b: 1\nsecurity:\n  login_lockout:\n    max_attempts: "+fuzzCanary+"\nc;d: 1\n")
	if !strings.Contains(verdict, "a;b") || !strings.Contains(verdict, "c;d") {
		t.Fatalf("premise: want key echoes carrying ';', got %q", verdict)
	}
	if leaksCanary(verdict) {
		t.Fatalf("real loader output flagged: %s", verdict)
	}
}
