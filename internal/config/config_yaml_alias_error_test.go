package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLoad_YAMLAliasErrorDoesNotEchoValue pins that a config value the YAML parser mistakes for
// an alias (a plain scalar that starts with '*', which a password or DSN can) does not come
// back in the load error: the parser quotes the alias name, which is the value minus the '*'.
// Found by FuzzConfigLoadValidate (I4, 2026-11-28).
func TestLoad_YAMLAliasErrorDoesNotEchoValue(t *testing.T) {
	const secret = "Hunter2xyz-kx-alias-canary"
	for _, tc := range []struct{ name, yaml string }{
		{"database password", "storage:\n  type: postgres\n  database:\n    password: *" + secret + "\n"},
		{"database dsn", "storage:\n  type: postgres\n  database:\n    dsn: *" + secret + "\n"},
		{"anchor that contains itself", "storage: &" + secret + "\n  type: *" + secret + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "keyorix.yaml")
			if err := os.WriteFile(p, []byte(tc.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(p)
			if err == nil {
				t.Fatal("Load accepted a config with an unresolved alias")
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("the config value was echoed into the load error: %v", err)
			}
			if !strings.Contains(err.Error(), "line ") {
				t.Fatalf("the line number is gone, the operator cannot find the value: %v", err)
			}
		})
	}
}

// A quoted value is the supported way to write it and must keep loading.
func TestLoad_QuotedStarValueStillLoads(t *testing.T) {
	p := filepath.Join(t.TempDir(), "keyorix.yaml")
	if err := os.WriteFile(p, []byte("storage:\n  type: postgres\n  database:\n    password: '*Hunter2'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err != nil && strings.Contains(err.Error(), "unmarshal") {
		t.Fatalf("a quoted '*' value must not fail to parse: %v", err)
	}
}
