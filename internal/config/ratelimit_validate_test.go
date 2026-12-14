package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A config built in code (not through Load) with an enabled limiter and no positive
// rate is refused by Validate; the zero value (limiter off) stays valid.
func TestValidate_RateLimitSection(t *testing.T) {
	assert.NoError(t, validateRateLimitSection(&Config{}))

	c := &Config{}
	c.Server.HTTP.RateLimit = RateLimitConfig{Enabled: true, RequestsPerSecond: 0}
	err := validateRateLimitSection(c)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "server.http.ratelimit.requests_per_second")

	c = &Config{}
	c.Server.GRPC.RateLimit = RateLimitConfig{Enabled: true, RequestsPerSecond: 5, Burst: -1}
	err = validateRateLimitSection(c)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "server.grpc.ratelimit.burst")

	c = &Config{}
	c.Server.GRPC.RateLimit = RateLimitConfig{Enabled: true, RequestsPerSecond: 5}
	assert.NoError(t, validateRateLimitSection(c), "burst 0 is the legacy 'burst = requests_per_second'")
}
