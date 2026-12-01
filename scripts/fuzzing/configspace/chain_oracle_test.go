package configspace

import (
	"errors"
	"testing"

	yaml "go.yaml.in/yaml/v4"
)

// opaque has a clean Error() and hands its cause out through Unwrap, as the YAML library's
// LoadError and the redacted wrappers do.
type opaque struct{ cause error }

func (e opaque) Error() string { return "redacted" }
func (e opaque) Unwrap() error { return e.cause }

// opaqueMulti is the same through the multi-error Unwrap() []error form.
type opaqueMulti struct{ causes []error }

func (e opaqueMulti) Error() string   { return "redacted" }
func (e opaqueMulti) Unwrap() []error { return e.causes }

// TestChainTexts_FindsASecretOnEveryKindOfLink watches the I4 chain oracle fail: a canary placed
// one level down an Unwrap chain, in one branch of a multi-error, or in an entry of the
// library's LoadErrors must reach i4Leak, while the top-level text of each error is clean.
func TestChainTexts_FindsASecretOnEveryKindOfLink(t *testing.T) {
	hidden := errors.New("cannot construct `" + envCanary + "` into int")
	clean := errors.New("redacted")
	le := &yaml.LoadErrors{Errors: []*yaml.LoadError{
		yaml.NewLoadError(yaml.ConstructorStage, "a harmless message", yaml.Mark{Line: 1}, nil),
		yaml.NewLoadError(yaml.ConstructorStage, "another harmless message", yaml.Mark{Line: 2}, hidden),
	}}
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"Unwrap chain", opaque{opaque{hidden}}},
		{"multi-error branch", opaqueMulti{[]error{clean, opaque{hidden}}}},
		{"cause of a LoadError", yaml.NewLoadError(yaml.ConstructorStage, "redacted", yaml.Mark{Line: 1}, hidden)},
		{"cause inside a LoadErrors entry", opaque{le}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if i4Leak(tc.err.Error(), nil, false) {
				t.Fatal("the top-level text already carries the canary: the case does not show the chain walk")
			}
			found := false
			for _, link := range chainTexts(tc.err) {
				found = found || i4Leak(link, nil, false)
			}
			if !found {
				t.Fatalf("the chain walk missed a canary hidden below the top-level text of %v", tc.err)
			}
		})
	}
	t.Run("a clean chain is not flagged", func(t *testing.T) {
		for _, link := range chainTexts(opaque{opaqueMulti{[]error{clean, clean}}}) {
			if i4Leak(link, nil, false) {
				t.Fatalf("clean link flagged: %s", link)
			}
		}
	})
}
