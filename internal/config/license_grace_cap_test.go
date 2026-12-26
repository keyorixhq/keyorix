package config

import (
	"bytes"
	"fmt"
	"log"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestValidate_LicenseGraceHoursCap: license.grace_hours above 2160 (90 days) no longer
// refuses the start (LICENSE-CLOCK-FIX-1, N3 (b)): Validate succeeds, clamps the value to
// 2160 and logs a WARNING naming the value and the cap. The cap itself and the default are
// accepted unchanged and without a WARNING.
func TestValidate_LicenseGraceHoursCap(t *testing.T) {
	sq := func(grace int) *Config {
		c := &Config{}
		c.Storage.Type = "local"
		c.Storage.Database.Path = "/tmp/x.db"
		c.License.GraceHours = grace
		return c
	}
	validate := func(c *Config) (string, error) {
		var buf bytes.Buffer
		log.SetOutput(&buf)
		defer log.SetOutput(os.Stderr)
		err := c.Validate()
		return buf.String(), err
	}
	for _, ok := range []int{0, 336, 2160} {
		c := sq(ok)
		out, err := validate(c)
		require.NoError(t, err, "grace_hours %d", ok)
		require.Equal(t, ok, c.License.GraceHours, "grace_hours %d must be kept", ok)
		require.NotContains(t, out, "license.grace_hours", "grace_hours %d", ok)
	}
	for _, big := range []int{2161, 876000} {
		c := sq(big)
		out, err := validate(c)
		require.NoError(t, err, "grace_hours %d must not refuse the start", big)
		require.Equal(t, 2160, c.License.GraceHours, "grace_hours %d is clamped", big)
		require.Equal(t, 90*24*time.Hour, c.LicenseGrace())
		require.Contains(t, out, fmt.Sprintf("WARNING: license.grace_hours is %d", big))
		require.Contains(t, out, "2160 (90 days): using 2160")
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
