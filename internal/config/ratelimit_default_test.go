package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func loadRateLimitYAML(t *testing.T, yaml string) (*Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "keyorix.yaml")
	require.NoError(t, os.WriteFile(p, []byte(yaml), 0600))
	return Load(p)
}

// A file without any ratelimit key gets the per-principal budgets on, with the Helm
// secureBaseline values: HTTP 50 requests/s burst 100, gRPC 25 requests/s burst 50.
func TestLoad_RateLimitDefaultsOnWhenKeysAbsent(t *testing.T) {
	for name, yaml := range map[string]string{
		"no server section":        "locale:\n  language: en\n",
		"server without ratelimit": "server:\n  http:\n    port: 8080\n  grpc:\n    port: 9090\n",
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := loadRateLimitYAML(t, yaml)
			require.NoError(t, err)
			assert.Equal(t, RateLimitConfig{Enabled: true, RequestsPerSecond: 50, Burst: 100}, cfg.Server.HTTP.RateLimit)
			assert.Equal(t, RateLimitConfig{Enabled: true, RequestsPerSecond: 25, Burst: 50}, cfg.Server.GRPC.RateLimit)
		})
	}
}

// An explicit enabled: false still turns the limiter off, per listener, and leaves
// the other listener on its default.
func TestLoad_RateLimitExplicitFalseDisables(t *testing.T) {
	cfg, err := loadRateLimitYAML(t, "server:\n  http:\n    ratelimit:\n      enabled: false\n")
	require.NoError(t, err)
	assert.False(t, cfg.Server.HTTP.RateLimit.Enabled)
	assert.True(t, cfg.Server.GRPC.RateLimit.Enabled, "gRPC keeps its default")

	cfg, err = loadRateLimitYAML(t, "server:\n  grpc:\n    ratelimit:\n      enabled: false\n      requests_per_second: 0\n")
	require.NoError(t, err, "numbers are not checked on a limiter that is off")
	assert.False(t, cfg.Server.GRPC.RateLimit.Enabled)
	assert.True(t, cfg.Server.HTTP.RateLimit.Enabled, "HTTP keeps its default")
}

// Explicit numbers win; one number written leaves the other at the default (rps) or
// at the limiter's own fallback (burst = rps), and `enabled: true` alone takes both
// defaults.
func TestLoad_RateLimitExplicitNumbers(t *testing.T) {
	cfg, err := loadRateLimitYAML(t, "server:\n  http:\n    ratelimit:\n      requests_per_second: 7\n      burst: 9\n")
	require.NoError(t, err)
	assert.Equal(t, RateLimitConfig{Enabled: true, RequestsPerSecond: 7, Burst: 9}, cfg.Server.HTTP.RateLimit)

	cfg, err = loadRateLimitYAML(t, "server:\n  http:\n    ratelimit:\n      requests_per_second: 7\n")
	require.NoError(t, err)
	assert.Equal(t, RateLimitConfig{Enabled: true, RequestsPerSecond: 7, Burst: 0}, cfg.Server.HTTP.RateLimit, "burst 0 means burst = requests_per_second in the limiter")

	cfg, err = loadRateLimitYAML(t, "server:\n  grpc:\n    ratelimit:\n      burst: 11\n")
	require.NoError(t, err)
	assert.Equal(t, RateLimitConfig{Enabled: true, RequestsPerSecond: 25, Burst: 11}, cfg.Server.GRPC.RateLimit)

	cfg, err = loadRateLimitYAML(t, "server:\n  http:\n    ratelimit:\n      enabled: true\n")
	require.NoError(t, err)
	assert.Equal(t, RateLimitConfig{Enabled: true, RequestsPerSecond: 50, Burst: 100}, cfg.Server.HTTP.RateLimit)
}

// A written non-positive number on an enabled limiter fails at load with a message
// naming the key and the way to turn the limiter off.
func TestLoad_RateLimitNonPositiveNumbersFail(t *testing.T) {
	for name, tc := range map[string]struct{ yaml, key string }{
		"http rps zero":       {"server:\n  http:\n    ratelimit:\n      requests_per_second: 0\n", "server.http.ratelimit.requests_per_second"},
		"http rps negative":   {"server:\n  http:\n    ratelimit:\n      requests_per_second: -5\n", "server.http.ratelimit.requests_per_second"},
		"http burst zero":     {"server:\n  http:\n    ratelimit:\n      burst: 0\n", "server.http.ratelimit.burst"},
		"grpc rps zero":       {"server:\n  grpc:\n    ratelimit:\n      requests_per_second: 0\n", "server.grpc.ratelimit.requests_per_second"},
		"grpc burst negative": {"server:\n  grpc:\n    ratelimit:\n      burst: -1\n", "server.grpc.ratelimit.burst"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := loadRateLimitYAML(t, tc.yaml)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.key)
			assert.Contains(t, err.Error(), "must be a positive integer")
			assert.Contains(t, err.Error(), ".enabled: false")
		})
	}
}
