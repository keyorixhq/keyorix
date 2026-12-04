package admin

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

// TestCollectTLSPosture_CleartextRule: posture mirrors the ADR-126 2.7 start-up
// rule (2.12): cleartext on an address other than loopback outside proxy mode is
// a deviation (a fresh install refuses it; an upgraded one is warned during the
// grace period), and so is a non-loopback bind with loopback-only names. Proxy
// mode is informational and shows the trusted proxy ranges (ADR-126 section 6).
func TestCollectTLSPosture_CleartextRule(t *testing.T) {
	deviations := func(r *postureReport) []string {
		var out []string
		for _, d := range r.deviations {
			out = append(out, d.category+": "+d.detail)
		}
		return out
	}

	t.Run("cleartext on all interfaces is a deviation", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.Server.HTTP = config.ServerInstanceConfig{Enabled: true, Host: "0.0.0.0"}
		r := &postureReport{}
		collectTLSPosture(cfg, r)
		require.Len(t, r.deviations, 1, "%q", deviations(r))
		assert.Equal(t, "tls", r.deviations[0].category)
		for _, want := range []string{"HTTP listener on 0.0.0.0", "server.certificates.source: proxy", "v0.100.0"} {
			assert.Contains(t, r.deviations[0].detail, want)
		}
	})
	t.Run("cleartext on loopback stays informational", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.Server.HTTP = config.ServerInstanceConfig{Enabled: true, Host: "127.0.0.1"}
		r := &postureReport{}
		collectTLSPosture(cfg, r)
		assert.Empty(t, r.deviations)
	})
	t.Run("proxy mode is informational and shows the trusted proxies", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.Server.Certificates.Source = config.CertSourceProxy
		cfg.Server.HTTP = config.ServerInstanceConfig{Enabled: true, Host: "0.0.0.0", TrustedProxies: []string{"10.0.0.5", "::ffff:172.20.0.0/112"}}
		cfg.Server.GRPC = config.ServerInstanceConfig{Enabled: true, Host: "::"}
		r := &postureReport{}
		collectTLSPosture(cfg, r)
		assert.Empty(t, r.deviations)
		info := strings.Join(r.informational, "\n")
		assert.Contains(t, info, "HTTP listener: TLS terminated at proxy")
		assert.Contains(t, info, "gRPC listener: TLS terminated at proxy")
		assert.Contains(t, info, "10.0.0.5/32, 172.20.0.0/16")
	})
	t.Run("proxy mode with unusable trusted_proxies is a deviation", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.Server.Certificates.Source = config.CertSourceProxy
		cfg.Server.HTTP = config.ServerInstanceConfig{Enabled: true, Host: "0.0.0.0"}
		r := &postureReport{}
		collectTLSPosture(cfg, r)
		require.Len(t, r.deviations, 1, "%q", deviations(r))
		assert.Contains(t, r.deviations[0].detail, "trusted_proxies is empty")
	})
	t.Run("loopback-only names on a network bind are a deviation", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.Server.Certificates = config.CertificatesConfig{Source: config.CertSourcePrivateCA, Names: []string{"localhost"}}
		cfg.Server.HTTP = config.ServerInstanceConfig{Enabled: true, Host: "0.0.0.0"}
		cfg.Server.HTTP.TLS.Enabled = true
		r := &postureReport{}
		collectTLSPosture(cfg, r)
		require.Len(t, r.deviations, 1, "%q", deviations(r))
		assert.Contains(t, r.deviations[0].detail, "server.certificates.names lists only localhost")
	})
}
