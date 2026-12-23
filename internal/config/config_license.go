package config

import (
	"fmt"
	"time"

	"github.com/keyorixhq/keyorix/pkg/licenseverify"
)

// LicenseConfig points at an installed offline license token and tunes its evaluation
// (ADR-065). All fields are optional; an empty Path means no license is installed.
type LicenseConfig struct {
	// Path is the file holding the license token (as written by `keyorix license install`).
	Path string `yaml:"path"`
	// DeploymentID, when set, is checked against a license bound to a deployment; a
	// mismatch degrades to the baseline (it never shuts the server down).
	DeploymentID string `yaml:"deployment_id"`
	// GraceHours is the post-expiry tolerance window during which features are retained
	// (with a loud warning) so a lapse doesn't instantly drop entitlement. Default 336 (14d);
	// at most licenseverify.MaxGraceHours (2160, 90 days): a larger value refuses to start.
	GraceHours int `yaml:"grace_hours"`
}

// LicenseGrace returns the configured post-expiry grace window, defaulting to 14 days and
// never above licenseverify.MaxGrace (Validate refuses a larger value; this clamp covers a
// caller that skipped Validate).
func (c *Config) LicenseGrace() time.Duration {
	if c.License.GraceHours <= 0 {
		return 14 * 24 * time.Hour
	}
	return min(time.Duration(c.License.GraceHours)*time.Hour, licenseverify.MaxGrace)
}

// validateLicenseSection refuses a license.grace_hours above the cap, naming the cap: a
// grace window of years would keep an expired licence granting (LICENSE-CLOCK-1, T-12).
func validateLicenseSection(c *Config) error {
	if c.License.GraceHours > licenseverify.MaxGraceHours {
		return fmt.Errorf("license.grace_hours is %d; the maximum is %d (90 days): lower it or remove it to use the default 336 (14 days)",
			c.License.GraceHours, licenseverify.MaxGraceHours)
	}
	return nil
}
