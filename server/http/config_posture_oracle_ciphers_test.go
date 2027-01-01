package http

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
)

// TestStructuralChecks_CipherScopeMatchesValidate pins the scope of the oracle's
// cipher-allowlist property to what the product accepts: allowed_ciphers is only
// read for an enabled listener, and ResolveCipherSuites trims each name. Those
// configurations pass Validate by design, so the oracle must not report them;
// an enabled listener with a name outside the allowlist must still be reported.
func TestStructuralChecks_CipherScopeMatchesValidate(t *testing.T) {
	const good = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
	if _, ok := config.SecureCipherSuiteNames[good]; !ok {
		t.Fatalf("fixture cipher %q is not in SecureCipherSuiteNames", good)
	}
	cases := []struct {
		name    string
		enabled bool
		ciphers []string
		want    bool
	}{
		{"disabled listener, unknown name", false, []string{"not-a-cipher"}, false},
		{"disabled listener, weak suite", false, []string{"TLS_RC4_128_SHA"}, false},
		{"enabled listener, padded valid name", true, []string{"  " + good + "\t"}, false},
		{"enabled listener, valid name", true, []string{good}, false},
		{"enabled listener, unknown name", true, []string{"not-a-cipher"}, true},
		{"enabled listener, weak suite", true, []string{"TLS_RC4_128_SHA"}, true},
		{"enabled listener, valid then unknown", true, []string{good, "not-a-cipher"}, true},
	}
	for _, tc := range cases {
		for _, which := range []string{"http", "grpc"} {
			t.Run(tc.name+"/"+which, func(t *testing.T) {
				inst := config.ServerInstanceConfig{Enabled: tc.enabled}
				inst.TLS.AllowedCiphers = tc.ciphers
				cfg := &config.Config{}
				cfg.Storage.Type = "sqlite"
				if which == "http" {
					cfg.Server.HTTP = inst
				} else {
					cfg.Server.GRPC = inst
				}
				got := false
				for _, v := range structuralChecks(cfg) {
					if v.String() == "P2: cipher name outside the allowlist accepted" {
						got = true
					}
				}
				if got != tc.want {
					t.Fatalf("cipher violation reported = %v, want %v", got, tc.want)
				}
			})
		}
	}
}
