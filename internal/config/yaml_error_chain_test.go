package config

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

// chainErrors returns err and every error reachable from it through Unwrap() error and
// Unwrap() []error, plus the entries of a *yaml.LoadErrors (the library gives them to
// errors.As, not to Unwrap).
func chainErrors(err error) []error {
	var out []error
	var walk func(error)
	walk = func(e error) {
		if e == nil {
			return
		}
		out = append(out, e)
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
	}
	return out
}

func loadYAMLText(t *testing.T, doc string) error {
	t.Helper()
	p := filepath.Join(t.TempDir(), "keyorix.yaml")
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(p)
	if err == nil {
		t.Fatalf("Load accepted a document that must fail:\n%s", doc)
	}
	return err
}

// TestLoad_YAMLErrorChainHoldsNoLibraryOriginal pins that no link of a config load error is
// the YAML library's own error. The library keeps the original, unrewritten message in an
// unexported cause that errors.Unwrap returns: an unknown key came back as the Go-type form
// "field X not found in type config.T" one level below the rewritten text, and a construct
// error as "cannot construct ... `<value>` ...". A logger or caller that walks the chain
// (errors.Unwrap, errors.As, a multi-error Unwrap) must find only the redacted text.
// Planted secrets are checked in full and as the 7-char prefix the library leaves when it cuts
// a long value.
func TestLoad_YAMLErrorChainHoldsNoLibraryOriginal(t *testing.T) {
	const secret = "Hunter2xyz-kx-chain-canary"
	needles := []string{secret, secret[:7]}
	for _, tc := range []struct{ name, doc string }{
		{"unknown top-level key", "securty:\n  x: 1\n"},
		{"unknown nested key", "storage:\n  databse: 1\n"},
		{"unknown key next to a value that cannot be constructed", "securty: 1\nstorage:\n  database:\n    max_open_conns: " + secret + "\n"},
		{"unknown key next to an alias", "securty: 1\nstorage:\n  database:\n    password: *" + secret + "\n"},
		{"unknown key next to a custom tag", "securty: 1\nstorage:\n  database:\n    max_open_conns: !" + secret + " 5\n"},
		{"value of the wrong type", "server:\n  http:\n    enabled: " + secret + "\n"},
		{"value of the wrong type, short", "server:\n  http:\n    enabled: pin1234\n"},
		{"custom tag", "!" + secret + "\n"},
		{"alias", "storage:\n  database:\n    password: *" + secret + "\n"},
		{"scalar where a section is expected", "storage: " + secret + "\n"},
		{"scalar where a list is expected", "sso:\n  providers: " + secret + "\n"},
		{"parse error with the value on the line", "storage:\n  database:\n password: " + secret + "\n"},
		{"duplicate key", "storage: {}\nstorage: " + secret + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := loadYAMLText(t, tc.doc)
			for _, text := range errorChainTexts(err) {
				for _, n := range append(needles, "pin1234") {
					if strings.Contains(text, n) {
						t.Fatalf("config value %q is reachable through the error chain: %s", n, text)
					}
				}
				for _, original := range []string{"not found in type", "`"} {
					if strings.Contains(text, original) {
						t.Fatalf("a chain link carries the library's unredacted text (%q): %s", original, text)
					}
				}
			}
			for _, e := range chainErrors(err) {
				if le, ok := e.(*yaml.LoadError); ok && errors.Unwrap(le) != nil {
					t.Fatalf("a *yaml.LoadError in the chain still has a cause: %v", errors.Unwrap(le))
				}
			}
		})
	}
}

// What the chain keeps: the library's types are still found by errors.As (callers that classify
// a decode failure keep working) and the position survives; only the cause is gone.
func TestRedactYAMLValues_KeepsLibraryTypesWithoutCause(t *testing.T) {
	decode := func(doc string) error {
		dec := yaml.NewDecoder(bytes.NewReader([]byte(doc)))
		dec.KnownFields(true)
		var cfg Config
		return dec.Decode(&cfg)
	}
	for _, tc := range []struct{ name, doc, wantLine string }{
		{"unknown key", "securty: 1\n", "line 1:"},
		{"construct error", "server:\n  http:\n    enabled: Hunter2xyz\n", "line 3:"},
		{"nothing to redact", "storage:\n  database:\n password: x\n", "line 3:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := decode(tc.doc)
			if raw == nil {
				t.Fatal("the decoder accepted the document: the premise of this test changed")
			}
			got := redactYAMLValues(describeUnknownKeys(raw))
			if !strings.Contains(got.Error(), tc.wantLine) {
				t.Fatalf("the error lost its position (want %q): %v", tc.wantLine, got)
			}
			if _, ok := errors.AsType[*yaml.LoadError](got); !ok {
				t.Fatalf("errors.As no longer finds a *yaml.LoadError in %T", got)
			}
			for _, e := range chainErrors(got) {
				if le, ok := e.(*yaml.LoadError); ok && errors.Unwrap(le) != nil {
					t.Fatalf("a *yaml.LoadError in the chain still has a cause: %v", errors.Unwrap(le))
				}
			}
		})
	}
}
