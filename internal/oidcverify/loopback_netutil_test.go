package oidcverify

import "testing"

// Red/green proof for CORE-ARCH-B7-1: this site now uses netutil.IsLoopbackHost,
// so plaintext http is accepted for every loopback spelling D5 names and still
// refused for everything else.

func TestLoopbackHostCanonical_JWKSScheme(t *testing.T) {
	for _, raw := range []string{"http://LOCALHOST:8080/jwks", "http://127.0.0.2/jwks", "http://[::1]/jwks"} {
		if err := validateJWKSScheme(raw); err != nil {
			t.Errorf("validateJWKSScheme(%q) = %v, want nil (loopback)", raw, err)
		}
	}
	for _, raw := range []string{"http://localhost./jwks", "http://idp.example.com/jwks", "http://0.0.0.0/jwks"} {
		if err := validateJWKSScheme(raw); err == nil {
			t.Errorf("validateJWKSScheme(%q) = nil, want a must-use-https refusal", raw)
		}
	}
}
