package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestValidate_LicenseGraceHoursCap: license.grace_hours above 2160 (90 days) refuses to
// start, and the message names the cap; the cap itself and the default are accepted.
func TestValidate_LicenseGraceHoursCap(t *testing.T) {
	sq := func(grace int) *Config {
		c := &Config{}
		c.Storage.Type = "local"
		c.Storage.Database.Path = "/tmp/x.db"
		c.License.GraceHours = grace
		return c
	}
	for _, ok := range []int{0, 336, 2160} {
		require.NoError(t, sq(ok).Validate(), "grace_hours %d", ok)
	}
	for _, bad := range []int{2161, 876000} {
		require.ErrorContains(t, sq(bad).Validate(), "license.grace_hours", "grace_hours %d", bad)
		require.ErrorContains(t, sq(bad).Validate(), "2160 (90 days)", "grace_hours %d", bad)
	}
}

// TestLicenseGrace_NeverAboveCap: the accessor the server wires into the gate clamps too,
// so a path that skips Validate cannot hand the gate a century of grace.
func TestLicenseGrace_NeverAboveCap(t *testing.T) {
	c := &Config{}
	c.License.GraceHours = 876000
	require.Equal(t, 90*24*time.Hour, c.LicenseGrace())
	c.License.GraceHours = 0
	require.Equal(t, 14*24*time.Hour, c.LicenseGrace())
}
