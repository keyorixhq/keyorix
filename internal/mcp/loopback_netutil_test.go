package mcp

import "testing"

// Red/green proof for CORE-ARCH-B7-1: this site now uses netutil.IsLoopbackHost,
// so plaintext http is accepted for every loopback spelling D5 names and still
// refused for everything else.

func TestLoopbackHostCanonical_KeyorixClientURL(t *testing.T) {
	for _, raw := range []string{"http://LOCALHOST:8080", "http://127.0.0.2:8080", "http://[::1]:8080"} {
		if err := validateKeyorixClientURL(raw); err != nil {
			t.Errorf("validateKeyorixClientURL(%q) = %v, want nil (loopback)", raw, err)
		}
	}
	for _, raw := range []string{"http://localhost.:8080", "http://keyorix.example.com", "http://0.0.0.0:8080"} {
		if err := validateKeyorixClientURL(raw); err == nil {
			t.Errorf("validateKeyorixClientURL(%q) = nil, want a must-use-https refusal", raw)
		}
	}
}
