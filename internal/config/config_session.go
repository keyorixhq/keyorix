package config

import (
	"fmt"
	"time"
)

// SessionConfig tunes session-token lifetimes for short-lived tokens with silent
// auto-refresh. Absent (zero value) means a 24h access window under a 12h absolute
// ceiling (ADR-135 D1), so a session ends 12h after login. An install that wants
// short-lived tokens sets a short access_ttl and relies on the client to refresh
// silently before each access window lapses.
type SessionConfig struct {
	// AccessTTL is how long an issued access token is valid before it must be
	// refreshed (e.g. "30m"). Empty = DefaultAccessTTLString (24h).
	AccessTTL string `yaml:"access_ttl"`
	// AbsoluteTTL caps total session lifetime from login: refreshing the access
	// window can never extend a session past it (e.g. "12h"). Empty =
	// DefaultAbsoluteTTL (12h). "0" = no ceiling, so a session can be refreshed
	// indefinitely; the start-up posture report warns about it.
	AbsoluteTTL string `yaml:"absolute_ttl"`
}

// DefaultAccessTTLString is the fallback access-token lifetime. It matches the
// historic hard-coded 24h so an install that does not configure a session block
// keeps exactly the old behaviour (no un-refreshing client is logged out).
const DefaultAccessTTLString = "24h"

// DefaultAbsoluteTTL is the ceiling an unset session.absolute_ttl gets (ADR-135 D1).
const DefaultAbsoluteTTL = 12 * time.Hour

// validateSessionSection refuses a session.access_ttl or session.absolute_ttl that
// GetAccessTTL / GetAbsoluteTTL would silently replace with a default: an
// unparsable value, a negative one, and for access_ttl zero. Unset values are fine,
// and absolute_ttl "0" stays valid: it is the documented spelling of "no ceiling".
// An unset absolute_ttl is the 12h default, not "no ceiling".
func validateSessionSection(c *Config) error {
	if raw := c.Session.AccessTTL; raw != "" {
		if d, err := time.ParseDuration(raw); err != nil || d <= 0 {
			return fmt.Errorf("session.access_ttl %q is not a positive duration such as \"30m\" or \"24h\"; unset it for the default (%s)", raw, DefaultAccessTTLString)
		}
	}
	if raw := c.Session.AbsoluteTTL; raw != "" {
		if d, err := time.ParseDuration(raw); err != nil || d < 0 {
			return fmt.Errorf("session.absolute_ttl %q is not a duration such as \"12h\" (or \"0\" for no ceiling); unset it for the default (12h)", raw)
		}
	}
	return nil
}

// GetAccessTTL parses AccessTTL, falling back to 24h when empty or invalid.
func (c *SessionConfig) GetAccessTTL() time.Duration {
	raw := c.AccessTTL
	if raw == "" {
		raw = DefaultAccessTTLString
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		d, _ = time.ParseDuration(DefaultAccessTTLString)
	}
	return d
}

// GetAbsoluteTTL parses AbsoluteTTL. Empty means DefaultAbsoluteTTL (12h); "0"
// (any zero duration) means "no ceiling" and returns 0, so sessions are then
// refreshable forever. Validate refuses an unparseable or negative value; should one
// get here anyway, it gets the default rather than no ceiling (fail closed).
func (c *SessionConfig) GetAbsoluteTTL() time.Duration {
	if c.AbsoluteTTL == "" {
		return DefaultAbsoluteTTL
	}
	d, err := time.ParseDuration(c.AbsoluteTTL)
	if err != nil || d < 0 {
		return DefaultAbsoluteTTL
	}
	return d
}

// AbsoluteCeilingOff reports whether the operator switched the ceiling off with an
// explicit "0", so a session can be refreshed forever.
func (c *SessionConfig) AbsoluteCeilingOff() bool {
	return c.GetAbsoluteTTL() == 0
}
