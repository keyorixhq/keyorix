package k8ssync

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/egressref"
)

// S25 (docs/security/egress-inventory.md): two scheme-only validators, the config-load one
// (K8SSYNC-007: only the name "localhost" over http) and the per-request re-check (any
// loopback host). Both must refuse every hostile spelling.
func TestValidateKeyorixURL_HostileURLForms(t *testing.T) {
	egressref.CheckHTTPSOrLoopbackHTTP(t, "k8ssync.validateKeyorixURL", validateKeyorixURL)
}

func TestValidateFetcherBaseURL_HostileURLForms(t *testing.T) {
	egressref.CheckHTTPSOrLoopbackHTTP(t, "k8ssync.validateFetcherBaseURL", validateFetcherBaseURL)
}

// K8SSYNC-007: the config check takes only the name, not a loopback IP.
func TestValidateKeyorixURL_LoopbackIPRefusedByConfigCheck(t *testing.T) {
	if err := validateKeyorixURL("http://localhost:8080/"); err != nil {
		t.Errorf("localhost must be accepted: %v", err)
	}
	for _, u := range []string{"http://127.0.0.1/", "http://[::1]/"} {
		if err := validateKeyorixURL(u); err == nil {
			t.Errorf("%q must be refused at config load (K8SSYNC-007)", u)
		}
	}
	for _, u := range []string{"http://127.0.0.1:8080/", "http://localhost/", "http://[::1]/"} {
		if err := validateFetcherBaseURL(u); err != nil {
			t.Errorf("runtime re-check must accept %q: %v", u, err)
		}
	}
}
