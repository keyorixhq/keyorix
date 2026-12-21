package mcp

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/egressref"
)

// S28 (docs/security/egress-inventory.md): KEYORIX_URL guard is scheme-only; see
// internal/notary/rfc3161_urlforms_test.go for the corpus rationale.
func TestValidateKeyorixClientURL_HostileURLForms(t *testing.T) {
	egressref.CheckHTTPSOrLoopbackHTTP(t, "mcp.validateKeyorixClientURL", validateKeyorixClientURL)
}

func TestValidateKeyorixClientURL_AcceptsLoopbackHTTP(t *testing.T) {
	for _, u := range []string{"http://localhost/", "http://127.0.0.1:8080/", "http://[::1]:8080/"} {
		if err := validateKeyorixClientURL(u); err != nil {
			t.Errorf("%q must be accepted for local development: %v", u, err)
		}
	}
}
