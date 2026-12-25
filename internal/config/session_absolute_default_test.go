package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// ADR-135 D1: an unset session.absolute_ttl means a 12h ceiling, "0" (or "0s") is
// the explicit "no ceiling", and any other valid duration is used as given. A
// value Validate refuses never reaches here at runtime; if one did, it gets the
// 12h default rather than no ceiling (fail closed).
func TestSessionConfig_AbsoluteTTLDefaultIs12h(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want time.Duration
	}{
		{"unset means the 12h default", "", 12 * time.Hour},
		{"0 means no ceiling", "0", 0},
		{"0s means no ceiling", "0s", 0},
		{"explicit duration", "30m", 30 * time.Minute},
		{"explicit longer duration", "72h", 72 * time.Hour},
		{"unparsable falls back to the default, not to no ceiling", "nonsense", 12 * time.Hour},
		{"negative falls back to the default, not to no ceiling", "-1h", 12 * time.Hour},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := SessionConfig{AbsoluteTTL: tc.raw}
			assert.Equal(t, tc.want, c.GetAbsoluteTTL())
		})
	}
}
