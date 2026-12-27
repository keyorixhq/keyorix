package notary

import "testing"

// Red/green proof for CORE-ARCH-B7-1: this site now uses netutil.IsLoopbackHost,
// so plaintext http is accepted for every loopback spelling D5 names and still
// refused for everything else.

func TestLoopbackHostCanonical_TSAURL(t *testing.T) {
	for _, raw := range []string{"http://LOCALHOST:3180/tsa", "http://127.0.0.2:3180/tsa", "http://[::1]:3180/tsa"} {
		if err := validateTSAURL(raw); err != nil {
			t.Errorf("validateTSAURL(%q) = %v, want nil (loopback)", raw, err)
		}
	}
	for _, raw := range []string{"http://localhost.:3180/tsa", "http://tsa.example.com/tsa", "http://0.0.0.0/tsa"} {
		if err := validateTSAURL(raw); err == nil {
			t.Errorf("validateTSAURL(%q) = nil, want a must-use-https refusal", raw)
		}
	}
}
