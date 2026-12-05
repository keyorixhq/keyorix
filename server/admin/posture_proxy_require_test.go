package admin

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

// TestCollectTLSPosture_ProxySourceWithRequireTransportTLS: the posture report
// agrees with the start-up check (issue #5114): with source proxy and a usable
// trusted_proxies the cleartext listener satisfies security.require_transport_tls
// and is the existing informational proxy line; every other shape that
// requirement refuses at start is still a deviation.
func TestCollectTLSPosture_ProxySourceWithRequireTransportTLS(t *testing.T) {
	proxyCfg := func(proxies []string) *config.Config {
		cfg := &config.Config{}
		cfg.Server.Certificates.Source = config.CertSourceProxy
		cfg.Server.HTTP = config.ServerInstanceConfig{Enabled: true, Host: "0.0.0.0", TrustedProxies: proxies}
		cfg.Server.GRPC = config.ServerInstanceConfig{Enabled: true, Host: "0.0.0.0"}
		cfg.Security.RequireTransportTLS = true
		return cfg
	}

	t.Run("usable trusted_proxies: informational, no deviation", func(t *testing.T) {
		r := &postureReport{}
		collectTLSPosture(proxyCfg([]string{"10.0.0.5", "172.20.0.0/16"}), r)
		assert.Empty(t, r.deviations)
		info := strings.Join(r.informational, "\n")
		assert.Contains(t, info, "HTTP listener: TLS terminated at proxy")
		assert.Contains(t, info, "gRPC listener: TLS terminated at proxy")
		assert.Contains(t, info, "10.0.0.5/32, 172.20.0.0/16")
	})
	t.Run("empty or too-wide trusted_proxies: still a deviation", func(t *testing.T) {
		for _, proxies := range [][]string{nil, {"0.0.0.0/0"}, {"0.0.0.0/1", "128.0.0.0/1"}, {"not-an-ip"}} {
			r := &postureReport{}
			collectTLSPosture(proxyCfg(proxies), r)
			require.NotEmpty(t, r.deviations, "trusted_proxies %q", proxies)
			for _, d := range r.deviations {
				assert.Equal(t, "tls", d.category)
			}
			assert.Contains(t, r.deviations[0].detail, "trusted_proxies", "trusted_proxies %q", proxies)
		}
	})
	t.Run("other sources without TLS and the requirement: still a deviation", func(t *testing.T) {
		for _, source := range []string{config.CertSourceBYO, config.CertSourcePrivateCA, config.CertSourceACME, ""} {
			cfg := proxyCfg([]string{"10.0.0.5"})
			cfg.Server.Certificates.Source = source
			cfg.Server.HTTP.Host = "127.0.0.1"
			cfg.Server.GRPC.Enabled = false
			r := &postureReport{}
			collectTLSPosture(cfg, r)
			require.Len(t, r.deviations, 1, "source %q: %+v", source, r.deviations)
			assert.Equal(t, "tls", r.deviations[0].category)
			assert.Contains(t, r.deviations[0].detail, "security.require_transport_tls")
		}
	})
}
