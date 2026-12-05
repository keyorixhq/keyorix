package main

import (
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
)

// proxyRequireCfg is server.certificates.source: proxy with both listeners
// enabled, cleartext, on every interface (the container shape), and
// security.require_transport_tls set.
func proxyRequireCfg(proxies []string) *config.Config {
	c := &config.Config{}
	c.Server.Certificates.Source = config.CertSourceProxy
	c.Server.HTTP = config.ServerInstanceConfig{Enabled: true, Host: "0.0.0.0", Port: "8080", TrustedProxies: proxies}
	c.Server.GRPC = config.ServerInstanceConfig{Enabled: true, Host: "0.0.0.0", Port: "9090"}
	c.Security.RequireTransportTLS = true
	return c
}

// TestCheckTransportTLSPosture_ProxySourceSatisfiesRequire: with source proxy
// the cleartext listener is the intended shape (TLS ends at the proxy), so a
// usable server.http.trusted_proxies satisfies security.require_transport_tls
// (issue #5114, ADR-126 2.7). Everything the peer filter does not make true
// stays refused.
func TestCheckTransportTLSPosture_ProxySourceSatisfiesRequire(t *testing.T) {
	t.Run("proxy source, usable trusted_proxies, cleartext, require: accepted", func(t *testing.T) {
		for _, proxies := range [][]string{{"10.0.0.5"}, {"10.0.0.0/24", "::1"}, {"::ffff:172.20.0.0/112"}} {
			if err := checkTransportTLSPosture(proxyRequireCfg(proxies)); err != nil {
				t.Errorf("trusted_proxies %q: proxy mode must satisfy require_transport_tls: %v", proxies, err)
			}
		}
	})
	t.Run("proxy source, loopback bind, require: accepted", func(t *testing.T) {
		c := proxyRequireCfg([]string{"10.0.0.5"})
		c.Server.HTTP.Host = "127.0.0.1"
		c.Server.GRPC.Host = "127.0.0.1"
		if err := checkTransportTLSPosture(c); err != nil {
			t.Errorf("loopback bind in proxy mode must pass: %v", err)
		}
	})
	t.Run("proxy source, only gRPC enabled, require: accepted", func(t *testing.T) {
		c := proxyRequireCfg([]string{"10.0.0.5"})
		c.Server.HTTP.Enabled = false
		if err := checkTransportTLSPosture(c); err != nil {
			t.Errorf("gRPC cleartext in proxy mode uses the HTTP trusted_proxies and must pass: %v", err)
		}
	})
	t.Run("proxy source, empty or too-wide trusted_proxies, require: refused", func(t *testing.T) {
		for _, proxies := range [][]string{nil, {}, {"0.0.0.0/0"}, {"0.0.0.0/1", "128.0.0.0/1"}, {"::ffff:0.0.0.0/96"}, {"not-an-ip"}} {
			err := checkTransportTLSPosture(proxyRequireCfg(proxies))
			if err == nil {
				t.Errorf("trusted_proxies %q: the peer filter cannot enforce this list, so require_transport_tls must stay refused", proxies)
				continue
			}
			if !strings.Contains(err.Error(), "trusted_proxies") {
				t.Errorf("trusted_proxies %q: error must name the setting to fix: %v", proxies, err)
			}
		}
	})
	t.Run("byo and private-ca without TLS, require: refused", func(t *testing.T) {
		for _, source := range []string{config.CertSourceBYO, config.CertSourcePrivateCA, config.CertSourceACME, ""} {
			c := proxyRequireCfg([]string{"10.0.0.5"})
			c.Server.Certificates.Source = source
			if err := checkTransportTLSPosture(c); err == nil {
				t.Errorf("source %q with TLS off and require_transport_tls set must be refused, trusted_proxies does not make it safe", source)
			}
		}
	})
	t.Run("proxy source, TLS off, require unset: still only warns", func(t *testing.T) {
		c := proxyRequireCfg([]string{"10.0.0.5"})
		c.Security.RequireTransportTLS = false
		if err := checkTransportTLSPosture(c); err != nil {
			t.Errorf("without the requirement cleartext only warns: %v", err)
		}
	})
}
