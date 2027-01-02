package config

import (
	"log"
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
	// at most licenseverify.MaxGraceHours (2160, 90 days): a larger value is clamped to it
	// with a WARNING (LICENSE-CLOCK-FIX-1, N3 (b)); it never refuses the start.
	GraceHours int `yaml:"grace_hours"`
	// BundleDest, when set, is the directory `keyorix bundle import --dest` stages update
	// bundles into. The server then never judges the licence below the signed release date of
	// the last import recorded there, when that record verifies; a record that is missing or
	// does not verify leaves the build date as the floor, with a WARNING (SECREVIEW-TAILS-JAN01-1).
	BundleDest string `yaml:"bundle_dest"`
}

// LicenseGrace returns the configured post-expiry grace window, defaulting to 14 days and
// never above licenseverify.MaxGrace (Validate clamps a larger value; this clamp covers a
// caller that skipped Validate).
func (c *Config) LicenseGrace() time.Duration {
	return licenseverify.GraceFromHours(c.License.GraceHours) // one conversion for server and CLI (F5)
}

// validateLicenseSection clamps a license.grace_hours above the cap to the cap and logs a
// WARNING naming both: a grace window of years would keep an expired licence granting
// (LICENSE-CLOCK-1, T-12), but a typo in it must not keep the server down (the licence
// never blocks start-up, ADR-065; LICENSE-CLOCK-FIX-1, N3 (b)). It never returns an error.
func validateLicenseSection(c *Config) error {
	if c.License.GraceHours > licenseverify.MaxGraceHours {
		log.Printf("WARNING: license.grace_hours is %d; the maximum is %d (90 days): using %d. Lower it or remove it to use the default 336 (14 days).",
			c.License.GraceHours, licenseverify.MaxGraceHours, licenseverify.MaxGraceHours)
		c.License.GraceHours = licenseverify.MaxGraceHours
	}
	return nil
}
