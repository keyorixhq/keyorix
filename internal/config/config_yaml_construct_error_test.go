package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLoad_YAMLConstructErrorDoesNotEchoValue pins that a config scalar the decoder cannot
// construct does not come back in the load error: a secret typed into a field of the wrong
// type is quoted by the library, and so is a custom tag. Found by FuzzConfigLoadValidate
// (I4, 2026-11-29).
func TestLoad_YAMLConstructErrorDoesNotEchoValue(t *testing.T) {
	const secret = "Hunter2xyz-kx-construct-canary"
	for _, tc := range []struct{ name, yaml, want string }{
		{"int field", "storage:\n  database:\n    max_open_conns: " + secret + "\n", "!!str value (not shown) into int"},
		{"bool field", "server:\n  http:\n    enabled: " + secret + "\n", "!!str value (not shown) into bool"},
		{"custom tag at top level", "!" + secret + "\n", "a custom tag value (not shown) into config.Config"},
		{"value with a backtick", "storage:\n  database:\n    max_open_conns: \"a`b" + secret + "\"\n", "value (not shown) into int"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "keyorix.yaml")
			if err := os.WriteFile(p, []byte(tc.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(p)
			if err == nil {
				t.Fatal("Load accepted a scalar of the wrong type")
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("the config value was echoed into the load error: %v", err)
			}
			if !strings.Contains(err.Error(), "line ") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("the error lost the line number or the field type (want %q): %v", tc.want, err)
			}
		})
	}
}
