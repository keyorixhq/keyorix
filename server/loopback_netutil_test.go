package main

import (
	"net/url"
	"testing"
)

// Red/green proof for CORE-ARCH-B7-1: this site now uses netutil.IsLoopbackHost,
// so plaintext http is accepted for every loopback spelling D5 names and still
// refused for everything else.

func TestLoopbackHostCanonical_SSOEndpoints(t *testing.T) {
	for _, raw := range []string{"http://LOCALHOST:8080/realms/x", "http://127.0.0.2:8080/realms/x", "http://[::1]:8080/realms/x"} {
		u, _ := url.Parse(raw)
		if err := requireSecureOrLoopback(u, "issuer"); err != nil {
			t.Errorf("requireSecureOrLoopback(%q) = %v, want nil (loopback)", raw, err)
		}
	}
	for _, raw := range []string{"http://localhost.:8080/realms/x", "http://idp.example.com/realms/x", "http://0.0.0.0/realms/x"} {
		u, _ := url.Parse(raw)
		if err := requireSecureOrLoopback(u, "issuer"); err == nil {
			t.Errorf("requireSecureOrLoopback(%q) = nil, want a must-use-https refusal", raw)
		}
	}
	iss, _ := url.Parse("http://localhost:8080/realms/x")
	if err := validateTokenEndpoint("http://LOCALHOST:8080/token", iss, nil); err != nil {
		t.Errorf("validateTokenEndpoint(LOCALHOST) = %v, want nil (loopback, same host as issuer)", err)
	}
	if err := validateTokenEndpoint("http://localhost.:8080/token", iss, nil); err == nil {
		t.Error("validateTokenEndpoint(localhost.) = nil, want a must-use-https refusal")
	}
}
