package servercert

import (
	"os"
	"strings"
	"testing"
)

// TestProxyCleartextSatisfiesRequireTLS_UsedByBothCallSites: the start-up check
// and the posture report must judge the proxy-mode requirement through the one
// helper, so they cannot drift. It reads the two call sites' source: it fails
// when either one stops calling the helper (an own copy of the condition
// would pass every behavioural test until the day the two disagree). It does
// not prove the call is on the require_transport_tls path; the behavioural
// tests of each call site do that.
func TestProxyCleartextSatisfiesRequireTLS_UsedByBothCallSites(t *testing.T) {
	for _, site := range []string{"../../server/startup_checks.go", "../../server/admin/posture.go"} {
		src, err := os.ReadFile(site) // #nosec G304 -- fixed in-repo path
		if err != nil {
			t.Fatalf("read call site %s: %v", site, err)
		}
		if !strings.Contains(string(src), "servercert.ProxyCleartextSatisfiesRequireTLS(") {
			t.Errorf("%s no longer calls servercert.ProxyCleartextSatisfiesRequireTLS: the start-up check and the posture report would stop sharing one condition", site)
		}
	}
}
