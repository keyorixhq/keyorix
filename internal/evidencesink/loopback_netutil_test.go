package evidencesink

import "testing"

// Red/green proof for CORE-ARCH-B7-1: this site now uses netutil.IsLoopbackHost,
// so plaintext http is accepted for every loopback spelling D5 names and still
// refused for everything else.

func TestLoopbackHostCanonical_Endpoint(t *testing.T) {
	for _, raw := range []string{"http://LOCALHOST:9000/hook", "http://127.0.0.2:9000/hook", "http://[::1]:9000/hook"} {
		if err := validateEndpoint(raw, true, false); err != nil {
			t.Errorf("validateEndpoint(%q) = %v, want nil (loopback)", raw, err)
		}
	}
	for _, raw := range []string{"http://localhost.:9000/hook", "http://localhost.example.com/hook", "http://10.0.0.1/hook", "http://0.0.0.0/hook"} {
		if err := validateEndpoint(raw, true, false); err == nil {
			t.Errorf("validateEndpoint(%q) = nil, want a must-use-https refusal", raw)
		}
	}
}
