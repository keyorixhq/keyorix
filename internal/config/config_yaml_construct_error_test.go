package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

// errorChainTexts returns Error() of err and of every error reachable from it through
// Unwrap() error and Unwrap() []error, so a value hidden one level down is found too. The
// library's LoadErrors has no Unwrap: its entries are reached through errors.As, so each of
// them (and the first LoadError a single-error chain holds) is walked as well.
func errorChainTexts(err error) []string {
	var out []string
	var walk func(error)
	walk = func(e error) {
		if e == nil {
			return
		}
		out = append(out, e.Error())
		switch u := e.(type) {
		case interface{ Unwrap() error }:
			walk(u.Unwrap())
		case interface{ Unwrap() []error }:
			for _, c := range u.Unwrap() {
				walk(c)
			}
		}
	}
	walk(err)
	if le, ok := errors.AsType[*yaml.LoadErrors](err); ok {
		for _, e := range le.Errors {
			walk(e)
		}
	} else if one, ok := errors.AsType[*yaml.LoadError](err); ok {
		walk(one)
	}
	return out
}

// assertNoValueInChain fails when any level of err's chain contains one of the needles.
func assertNoValueInChain(t *testing.T, err error, needles ...string) {
	t.Helper()
	for _, text := range errorChainTexts(err) {
		for _, n := range needles {
			if strings.Contains(text, n) {
				t.Fatalf("the config value %q is reachable through the error chain: %s", n, text)
			}
		}
	}
}

// TestLoad_YAMLConstructErrorDoesNotEchoValue pins that a config scalar the decoder cannot
// construct does not come back in the load error: a secret typed into a field of the wrong
// type is quoted by the library, and so is a custom tag. The whole Unwrap chain is checked,
// not only the top-level text: the library keeps the original message as the cause. Found by
// FuzzConfigLoadValidate (I4, 2026-11-29).
func TestLoad_YAMLConstructErrorDoesNotEchoValue(t *testing.T) {
	const secret = "Hunter2xyz-kx-construct-canary"
	// The library cuts a value over 10 chars to 7 chars plus "...", so the full canary alone
	// would never be found in its text; "Hunter2" is the part it can still leak.
	for _, tc := range []struct{ name, yaml, want string }{
		{"int field", "storage:\n  database:\n    max_open_conns: " + secret + "\n", "!!str value (not shown) into int"},
		{"bool field", "server:\n  http:\n    enabled: " + secret + "\n", "!!str value (not shown) into bool"},
		{"short value in an int field", "storage:\n  database:\n    max_open_conns: pin1234\n", "!!str value (not shown) into int"},
		{"short value in a bool field", "server:\n  http:\n    enabled: pin1234\n", "!!str value (not shown) into bool"},
		{"custom tag at top level", "!" + secret + "\n", "a custom tag value (not shown) into config.Config"},
		{"short custom tag on an int", "storage:\n  database:\n    max_open_conns: !pin1234 5\n", "a custom tag value (not shown) into int"},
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
			assertNoValueInChain(t, err, secret, "Hunter2", "pin1234")
			if !strings.Contains(err.Error(), tc.want) || (tc.name != "explicit standard tag on a value that does not parse" && !strings.Contains(err.Error(), "line ")) {
				t.Fatalf("the error lost the line number or the field type (want %q): %v", tc.want, err)
			}
		})
	}
}

// The other readers of the config file wrap the library's parse error too, and the posture
// page reads the file again at runtime, so Load having rejected it at startup does not cover them.
func TestExplicitlySetPaths_AliasErrorDoesNotEchoValue(t *testing.T) {
	const secret = "Hunter2xyz-kx-paths-canary"
	_, err := explicitlySetPathsIn([]byte("storage:\n  database:\n    password: *" + secret + "\n"))
	if err == nil {
		t.Fatal("the parser accepted an unresolved alias: the premise of this test changed")
	}
	assertNoValueInChain(t, err, secret, "Hunter2")
}

// SaveFields re-reads the existing file, so it has its own parse-error path.
func TestSaveFields_AliasErrorDoesNotEchoValue(t *testing.T) {
	const secret = "Hunter2xyz-kx-save-canary"
	p := filepath.Join(t.TempDir(), "keyorix.yaml")
	if err := os.WriteFile(p, []byte("storage:\n  database:\n    password: *"+secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := SaveFields(p, map[string]any{"server.http.enabled": true})
	if err == nil {
		t.Fatal("SaveFields accepted an unresolved alias: the premise of this test changed")
	}
	assertNoValueInChain(t, err, secret, "Hunter2")
}

// explicitSecurityKeys is a reader too; a parse error must not carry the value either.
func TestExplicitSecurityKeys_AliasErrorDoesNotEchoValue(t *testing.T) {
	const secret = "Hunter2xyz-kx-seckeys-canary"
	_, err := explicitSecurityKeys([]byte("security: *" + secret + "\n"))
	if err == nil {
		t.Fatal("explicitSecurityKeys accepted an unresolved alias: the premise of this test changed")
	}
	assertNoValueInChain(t, err, secret, "Hunter2")
}
