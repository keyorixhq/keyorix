package servercert

import (
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
)

// TestProxyCleartextSatisfiesRequireTLS: only source proxy with a trusted_proxies
// list the peer filter can enforce satisfies require_transport_tls without TLS.
func TestProxyCleartextSatisfiesRequireTLS(t *testing.T) {
	cases := []struct {
		name    string
		source  string
		proxies []string
		wantOK  bool
		wantErr string
	}{
		{"proxy, one address", config.CertSourceProxy, []string{"10.0.0.5"}, true, ""},
		{"proxy, networks", config.CertSourceProxy, []string{"10.0.0.0/24", "fd00::/8"}, true, ""},
		{"proxy, IPv4-mapped network", config.CertSourceProxy, []string{"::ffff:172.20.0.0/112"}, true, ""},
		{"proxy, empty", config.CertSourceProxy, nil, false, "trusted_proxies is empty"},
		{"proxy, /0", config.CertSourceProxy, []string{"0.0.0.0/0"}, false, "matches every address"},
		{"proxy, halves cover IPv4", config.CertSourceProxy, []string{"0.0.0.0/1", "128.0.0.0/1"}, false, "together match every IPv4"},
		{"proxy, mapped /96 covers IPv4", config.CertSourceProxy, []string{"::ffff:0.0.0.0/96"}, false, "trusted_proxies"},
		{"proxy, unparsable", config.CertSourceProxy, []string{"not-an-ip"}, false, "not an IP address"},
		{"byo, proxies listed", config.CertSourceBYO, []string{"10.0.0.5"}, false, ""},
		{"private-ca, proxies listed", config.CertSourcePrivateCA, []string{"10.0.0.5"}, false, ""},
		{"acme, proxies listed", config.CertSourceACME, []string{"10.0.0.5"}, false, ""},
		{"legacy (no source), proxies listed", "", []string{"10.0.0.5"}, false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Server.Certificates.Source = c.source
			cfg.Server.HTTP.TrustedProxies = c.proxies
			ok, err := ProxyCleartextSatisfiesRequireTLS(cfg)
			if ok != c.wantOK {
				t.Fatalf("ok = %v, want %v (err %v)", ok, c.wantOK, err)
			}
			switch {
			case c.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)):
				t.Fatalf("error = %v, want it to contain %q", err, c.wantErr)
			}
		})
	}
}
