package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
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
		{"short value that ends like the message", "storage:\n  database:\n    max_open_conns: \"` into a-S\"\n", "value (not shown) into int"},
		{"custom tag with the !! handle", "storage:\n  database:\n    max_open_conns: !!" + secret + " 5\n", "a custom tag value (not shown) into int"},
		{"custom tag with an escaped space", "storage:\n  database:\n    max_open_conns: !" + secret + "%20x 5\n", "a custom tag value (not shown) into int"},
		{"custom tag with an escaped backtick and into", "!a%60%20into%20b%20" + secret + "\n", "a custom tag value (not shown) into config.Config"},
		{"explicit standard tag on a value that does not parse", "storage:\n  database:\n    max_open_conns: !!int " + secret + "\n", "value (not shown) as a !!int"},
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
			if le, ok := errors.AsType[*yaml.LoadErrors](err); ok {
				for _, e := range le.Errors {
					if strings.Contains(e.Error(), secret) {
						t.Fatalf("errors.As reaches a library error that still holds the value: %v", e)
					}
				}
			}
			if one, ok := errors.AsType[*yaml.LoadError](err); ok && strings.Contains(one.Error(), secret) {
				t.Fatalf("errors.As reaches a library error that still holds the value: %v", one)
			}
			if !strings.Contains(err.Error(), tc.want) || (tc.name != "explicit standard tag on a value that does not parse" && !strings.Contains(err.Error(), "line ")) {
				t.Fatalf("the error lost the line number or the field type (want %q): %v", tc.want, err)
			}
		})
	}
}

// The other two readers of the config file wrap the library's parse error too, and the posture
// page reads the file again at runtime, so Load having rejected it at startup does not cover them.
func TestExplicitlySetPaths_AliasErrorDoesNotEchoValue(t *testing.T) {
	const secret = "Hunter2xyz-kx-paths-canary"
	_, err := explicitlySetPathsIn([]byte("storage:\n  database:\n    password: *" + secret + "\n"))
	if err == nil {
		t.Skip("the parser accepts an unresolved alias into a yaml.Node here")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("the config value was echoed: %v", err)
	}
}
