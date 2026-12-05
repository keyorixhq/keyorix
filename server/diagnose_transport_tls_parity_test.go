// diagnose_transport_tls_parity_test.go -- DIAGNOSE-BOOT-PARITY-1 item 3:
// `admin diagnose` mirrors checkTransportTLSPosture's refusals
// (admin.CheckTransportTLSPosture) because package server cannot be imported
// from server/admin. This runs both over a matrix of configs and fails on any
// difference in the verdict or the error text, so editing the boot function's
// rule or wording without the mirror (or the other way round) is red.
package main

import (
	"fmt"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/server/admin"
)

func TestDiagnoseTransportTLSMatchesBoot(t *testing.T) {
	type listener = config.ServerInstanceConfig
	httpVariants := map[string]listener{
		"http off":             {Enabled: false},
		"http cleartext":       {Enabled: true, Host: "127.0.0.1", Port: "8080"},
		"http cleartext + tp":  {Enabled: true, Host: "0.0.0.0", Port: "8080", TrustedProxies: []string{"10.0.0.5"}},
		"http cleartext + bad": {Enabled: true, Host: "0.0.0.0", Port: "8080", TrustedProxies: []string{"not-an-ip"}},
		"http cleartext + all": {Enabled: true, Host: "0.0.0.0", Port: "8080", TrustedProxies: []string{"0.0.0.0/0"}},
		"http tls":             {Enabled: true, Host: "0.0.0.0", Port: "8443", TLS: config.TLSConfig{Enabled: true}},
		"http tls weak cipher": {Enabled: true, Host: "0.0.0.0", Port: "8443", TLS: config.TLSConfig{Enabled: true, AllowedCiphers: []string{"TLS_RSA_WITH_RC4_128_SHA"}}},
	}
	grpcVariants := map[string]listener{
		"grpc off":       {Enabled: false},
		"grpc cleartext": {Enabled: true, Host: "127.0.0.1", Port: "9090"},
		"grpc tls":       {Enabled: true, Host: "0.0.0.0", Port: "9443", TLS: config.TLSConfig{Enabled: true}},
	}
	refusals := 0
	for hn, h := range httpVariants {
		for gn, g := range grpcVariants {
			for _, source := range []string{"", config.CertSourceProxy, config.CertSourceBYO} {
				for _, require := range []bool{false, true} {
					cfg := &config.Config{}
					cfg.Server.HTTP, cfg.Server.GRPC = h, g
					cfg.Server.Certificates.Source = source
					cfg.Security.RequireTransportTLS = require
					name := fmt.Sprintf("%s/%s/source=%q/require=%v", hn, gn, source, require)

					boot, mirror := checkTransportTLSPosture(cfg), admin.CheckTransportTLSPosture(cfg)
					switch {
					case (boot == nil) != (mirror == nil):
						t.Errorf("%s: boot refuses=%v, diagnose refuses=%v\n boot:     %v\n diagnose: %v", name, boot != nil, mirror != nil, boot, mirror)
					case boot != nil && boot.Error() != mirror.Error():
						t.Errorf("%s: the refusal text differs\n boot:     %v\n diagnose: %v", name, boot, mirror)
					}
					if boot != nil {
						refusals++
					}
				}
			}
		}
	}
	if refusals == 0 {
		t.Fatal("vacuous: the matrix never made boot refuse, so the parity proves nothing")
	}
}
