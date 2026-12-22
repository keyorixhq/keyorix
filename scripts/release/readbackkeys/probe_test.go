package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/pkg/trust"
)

// classify reads pkg/trust's error texts out of the CLI's answer; if a text changes there, the purpose
// check must fail closed (vUnclear), and this test names the text that moved.
func TestClassifyMatchesTrustErrors(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want verdict
	}{
		{trust.ErrBadSignature, vTrusted},
		{trust.ErrUnknownKey, vAbsent},
		{trust.ErrNoKeys, vAbsent},
		{trust.ErrKeyExpired, vExpired},
		{errors.New("trust: bad key-id"), vUnclear},
	} {
		out := "Error: verification failed (fail-closed): bundle: manifest signature: " + tc.err.Error() + "\n"
		if got := classify(out); got != tc.want {
			t.Errorf("classify(%q) = %q, want %q", tc.err, got, tc.want)
		}
	}
}

func TestSpecIDs(t *testing.T) {
	ids, err := specIDs("update-2026=" + testKey + "@2028-06-30,update-2027=" + testKey)
	if err != nil || strings.Join(ids, " ") != "update-2026 update-2027" {
		t.Fatalf("specIDs = %v, %v", ids, err)
	}
	if ids, err := specIDs(""); err != nil || len(ids) != 0 {
		t.Fatalf("empty spec = %v, %v", ids, err)
	}
	for _, bad := range []string{"noequals", "=" + testKey, "a b=" + testKey} {
		if _, err := specIDs(bad); err == nil {
			t.Errorf("specIDs(%q) accepted", bad)
		}
	}
}

// With no committed key there is nothing to prove: both subcommands fail rather than pass empty.
func TestNoKeysIsAFailure(t *testing.T) {
	var out, errb bytes.Buffer
	if got := run([]string{"purpose", "/nonexistent/cli", "", ""}, &out, &errb); got != 1 {
		t.Errorf("purpose with no keys: exit %d, want 1 (%s)", got, errb.String())
	}
	if got := run([]string{"probes", "/nonexistent/cli", t.TempDir(), "", ""}, &out, &errb); got != 1 {
		t.Errorf("probes with no keys: exit %d, want 1 (%s)", got, errb.String())
	}
}
