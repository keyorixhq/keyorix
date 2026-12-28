package admin

import (
	"slices"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
)

// TestPQKEKWrapPosture pins Q4 of docs/design/pq-key-wrapping.md (ADR-143): an
// azure-kms KEK wrap, as primary or fallback, prints the not-quantum-resistant
// warning; symmetric KMS providers, other providers and disabled encryption do
// not; it is never a deviation.
func TestPQKEKWrapPosture(t *testing.T) {
	kp := func(typ string, fallbacks ...string) config.KeyProviderConfig {
		c := config.KeyProviderConfig{Type: typ}
		for _, f := range fallbacks {
			c.Fallbacks = append(c.Fallbacks, config.KeyProviderConfig{Type: f})
		}
		return c
	}
	cases := []struct {
		name    string
		enabled bool
		kp      config.KeyProviderConfig
		want    bool
	}{
		{"azure-kms primary", true, kp("azure-kms"), true},
		{"azure-kms fallback", true, kp("tpm", "azure-kms"), true},
		{"aws-kms", true, kp("aws-kms"), false},
		{"gcp-kms with password fallback", true, kp("gcp-kms", "password"), false},
		{"password", true, kp("password"), false},
		{"azure-kms but encryption off", false, kp("azure-kms"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Storage.Encryption.Enabled = tc.enabled
			cfg.Storage.Encryption.KeyProvider = tc.kp
			report := &postureReport{}
			collectPQKEKWrapPosture(cfg, report)
			if got := slices.Contains(report.warnings, azureKMSQuantumWarning); got != tc.want {
				t.Fatalf("warning present = %v, want %v (warnings %q)", got, tc.want, report.warnings)
			}
			if len(report.deviations) != 0 || len(report.warnings) > 1 {
				t.Fatalf("want at most one warning and no deviation, got warnings %q deviations %v", report.warnings, report.deviations)
			}
		})
	}
}
