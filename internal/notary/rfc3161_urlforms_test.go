package notary

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/egressref"
)

// S06 (docs/security/egress-inventory.md): the TSA URL guard is scheme-only, so the host
// spellings that confuse a "loopback" check are the whole attack surface. Table-driven over
// the shared hostile corpus; the oracle's red proof is TestCheckHTTPSOrLoopbackHTTP_RedProof
// in internal/fuzzutil/egressref.
func TestValidateTSAURL_HostileURLForms(t *testing.T) {
	egressref.CheckHTTPSOrLoopbackHTTP(t, "notary.validateTSAURL", validateTSAURL)
}

func TestValidateTSAURL_AcceptsLoopbackHTTP(t *testing.T) {
	for _, u := range []string{"http://localhost/tsa", "http://127.0.0.1:8080/tsa", "http://[::1]:8080/tsa"} {
		if err := validateTSAURL(u); err != nil {
			t.Errorf("%q must be accepted for local testing: %v", u, err)
		}
	}
}
