package config

import "testing"

// Red/green proof for CORE-ARCH-B7-1: this site now uses netutil.IsLoopbackHost,
// so plaintext http is accepted for every loopback spelling D5 names and still
// refused for everything else.

// internal/config used to accept only the literals localhost, 127.0.0.1 and ::1
// (after lower-casing); it now accepts every loopback IP (D5 widening).
func TestLoopbackHostCanonical_WebAuthnOrigin(t *testing.T) {
	for _, o := range []string{"http://127.0.0.2:8080", "http://[::ffff:127.0.0.1]:8080", "http://[0:0:0:0:0:0:0:1]:8080", "http://LOCALHOST:8080"} {
		wc := WebAuthnConfig{Enabled: true, RPID: "example.com", RPOrigins: []string{o}}
		if err := validateWebAuthnRP(wc); err != nil {
			t.Errorf("validateWebAuthnRP(%q) = %v, want nil (loopback)", o, err)
		}
	}
	for _, o := range []string{"http://localhost.:8080", "http://10.0.0.1:8080", "http://0.0.0.0:8080", "http://example.com"} {
		wc := WebAuthnConfig{Enabled: true, RPID: "example.com", RPOrigins: []string{o}}
		if err := validateWebAuthnRP(wc); err == nil {
			t.Errorf("validateWebAuthnRP(%q) = nil, want a must-use-https refusal", o)
		}
	}
}
