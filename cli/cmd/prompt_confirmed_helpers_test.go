package cmd

// Test doubles for the confirmed hidden prompts (prompt_confirmed.go): a terminal stand-in
// that answers each no-echo read from a script, and an API stand-in that counts requests.

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// scriptedTerminal makes stdin look like a terminal whose successive no-echo reads return
// answers in order (an exhausted script is a read error). The returned counter is the number
// of no-echo reads.
func scriptedTerminal(t *testing.T, answers ...string) *int {
	t.Helper()
	origIs, origRead := stdinIsTerminal, readHiddenLine
	reads := 0
	stdinIsTerminal = func() bool { return true }
	readHiddenLine = func() ([]byte, error) {
		if reads >= len(answers) {
			reads++
			return nil, errors.New("scripted terminal: no more answers")
		}
		a := answers[reads]
		reads++
		return []byte(a), nil
	}
	t.Cleanup(func() { stdinIsTerminal, readHiddenLine = origIs, origRead })
	return &reads
}

// hitCounter is an API stand-in that records every request: a mismatched confirmation must
// leave it at zero.
func hitCounter(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"data":{"already_initialized":true,"id":1,"name":"x"}}`)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

// clearEnv unsets (for the test) variables a developer's shell may have set.
func clearEnv(t *testing.T, names ...string) {
	t.Helper()
	for _, n := range names {
		t.Setenv(n, "") // lookupSecretEnv treats an empty value as unset
	}
}
