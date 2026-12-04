package servercert

import (
	"fmt"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
)

// TestCleartextOnNetwork_Matrix is ADR-126 section 3's cleartext matrix: bind
// (loopback, LAN IP, 0.0.0.0, ::) x TLS x source, on both listeners. Only a
// listener without TLS on an address reachable from the network, outside
// source proxy, is reported (and so refused at start).
func TestCleartextOnNetwork_Matrix(t *testing.T) {
	hosts := []struct {
		host     string
		loopback bool
	}{
		{"", true}, // empty is config.DefaultBindHost (127.0.0.1)
		{"127.0.0.1", true},
		{"127.0.0.2", true},
		{"localhost", true},
		{"::1", true},
		{"10.20.0.5", false},
		{"0.0.0.0", false},
		{"::", false},
		{"fe80::1", false},
		{"::ffff:10.20.0.5", false},
	}
	for _, h := range hosts {
		for _, tlsOn := range []bool{false, true} {
			for _, source := range []string{"", config.CertSourceProxy, config.CertSourceBYO, config.CertSourcePrivateCA} {
				for _, listener := range []string{"HTTP", "gRPC"} {
					name := fmt.Sprintf("%s/host=%q/tls=%v/source=%q", listener, h.host, tlsOn, source)
					t.Run(name, func(t *testing.T) {
						cfg := &config.Config{}
						cfg.Server.Certificates.Source = source
						inst := config.ServerInstanceConfig{Enabled: true, Host: h.host, Port: "8080"}
						inst.TLS.Enabled = tlsOn
						if listener == "HTTP" {
							cfg.Server.HTTP = inst
						} else {
							cfg.Server.GRPC = inst
						}
						got := CleartextOnNetwork(cfg)
						want := !tlsOn && !h.loopback && source != config.CertSourceProxy
						if want != (len(got) == 1) || len(got) > 1 {
							t.Fatalf("CleartextOnNetwork = %+v, want exposure=%v", got, want)
						}
						if want && (got[0].Listener != listener || got[0].Host != inst.BindHost()) {
							t.Fatalf("exposure = %+v, want listener %s host %s", got[0], listener, inst.BindHost())
						}
					})
				}
			}
		}
	}
}

// TestCleartextOnNetwork_DisabledListenerIgnored: a disabled listener serves
// nothing, whatever its host.
func TestCleartextOnNetwork_DisabledListenerIgnored(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.HTTP = config.ServerInstanceConfig{Enabled: false, Host: "0.0.0.0", Port: "8080"}
	cfg.Server.GRPC = config.ServerInstanceConfig{Enabled: false, Host: "::", Port: "9090"}
	if got := CleartextOnNetwork(cfg); len(got) != 0 {
		t.Fatalf("CleartextOnNetwork = %+v, want none", got)
	}
}

// TestCleartextRuleError_PlainWords: the refusal names the listener and the
// address, and says what to do: TLS, a loopback bind, or proxy mode with the
// proxies listed.
func TestCleartextRuleError_PlainWords(t *testing.T) {
	err := CleartextRuleError([]CleartextExposure{{Listener: "HTTP", Host: "0.0.0.0"}, {Listener: "gRPC", Host: "10.20.0.5"}})
	if err == nil {
		t.Fatal("CleartextRuleError returned nil for two exposures")
	}
	for _, want := range []string{
		"HTTP listener on 0.0.0.0", "gRPC listener on 10.20.0.5", "cleartext",
		"server.certificates", "127.0.0.1", "server.certificates.source: proxy", "server.http.trusted_proxies",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
	if CleartextRuleError(nil) != nil {
		t.Error("CleartextRuleError(nil) must be nil")
	}
}

// TestLoopbackNamesOnNetwork: a non-loopback bind whose declared names are
// loopback-only is refused in every mode (ADR-126 2.7), before a client gets a
// name error. No names (legacy, or proxy without names) is not judged.
func TestLoopbackNamesOnNetwork(t *testing.T) {
	cases := []struct {
		name    string
		source  string
		names   []string
		host    string
		enabled bool
		refused bool
	}{
		{"localhost names, all interfaces", config.CertSourcePrivateCA, []string{"localhost"}, "0.0.0.0", true, true},
		{"loopback IP names, LAN IP", config.CertSourceBYO, []string{"127.0.0.1", "::1"}, "10.20.0.5", true, true},
		{"localhost names, proxy mode, all interfaces", config.CertSourceProxy, []string{"localhost"}, "::", true, true},
		{"localhost names, loopback bind", config.CertSourcePrivateCA, []string{"localhost"}, "127.0.0.1", true, false},
		{"localhost names, default bind", config.CertSourcePrivateCA, []string{"localhost"}, "", true, false},
		{"real name, all interfaces", config.CertSourcePrivateCA, []string{"keyorix.lab.example"}, "0.0.0.0", true, false},
		{"LAN IP name, all interfaces", config.CertSourcePrivateCA, []string{"10.20.0.5"}, "0.0.0.0", true, false},
		{"no names (legacy)", "", nil, "0.0.0.0", true, false},
		{"no names (proxy)", config.CertSourceProxy, nil, "0.0.0.0", true, false},
		{"localhost names, disabled listener on all interfaces", config.CertSourcePrivateCA, []string{"localhost"}, "0.0.0.0", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Server.Certificates.Source = tc.source
			cfg.Server.Certificates.Names = tc.names
			cfg.Server.HTTP = config.ServerInstanceConfig{Enabled: true, Host: "127.0.0.1", Port: "8080"}
			cfg.Server.GRPC = config.ServerInstanceConfig{Enabled: tc.enabled, Host: tc.host, Port: "9090"}
			err := LoopbackNamesOnNetwork(cfg)
			if tc.refused != (err != nil) {
				t.Fatalf("LoopbackNamesOnNetwork = %v, want refused=%v", err, tc.refused)
			}
			if err != nil {
				for _, want := range []string{"gRPC", tc.host, "server.certificates.names", "name error"} {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("error %q does not contain %q", err, want)
					}
				}
			}
		})
	}
}

// TestCleartextGraceOpen: the upgrade grace period is driven by the release
// this binary is (ADR-126 2.8: warn in release N, refuse from N+2), never by the
// calendar. A build without a release version is enforced (fail closed).
func TestCleartextGraceOpen(t *testing.T) {
	cases := []struct {
		version string
		open    bool
	}{
		{"v0.97.0", true},
		{"v0.98.0", true},
		{"v0.98.3", true},
		{"0.99.0", true},
		{"v0.99.9-rc.2", true},
		{"v0.100.0", false},
		{"v0.100.0-rc.1", false},
		{"0.100.1", false},
		{"v0.101.0", false},
		{"v1.0.0", false},
		{"dev", false},
		{"", false},
		{"v0", false},
		{"v0.x.0", false},
		{"v-1.98.0", false},
	}
	for _, tc := range cases {
		open, why := CleartextGraceOpen(tc.version)
		if open != tc.open {
			t.Errorf("CleartextGraceOpen(%q) = %v (%s), want %v", tc.version, open, why, tc.open)
		}
		if why == "" {
			t.Errorf("CleartextGraceOpen(%q) gave no reason", tc.version)
		}
	}
}
