package main

// encryption_at_rest_optout_warning_test.go -- REDTEAM D-6 leftover: the
// "has no effect" warning for a stale storage.encryption.insecure_disable_encryption_at_rest
// next to enabled: true must appear in exactly that state and in no other.

import (
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
)

func TestEnforceEncryptionAtRestOptOut_LeftoverOptOutWarning(t *testing.T) {
	const warnKey = "WARNING: " + config.EncryptionAtRestOptOutKey + ": true has no effect"

	cases := []struct {
		name     string
		enabled  bool
		optOut   bool
		wantWarn bool
		wantErr  bool
	}{
		{"enabled with leftover opt-out warns", true, true, true, false},
		{"enabled without opt-out is silent", true, false, false, false},
		{"off with opt-out is silent here (posture warns elsewhere)", false, true, false, false},
		{"off without opt-out refuses and does not warn", false, false, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Storage.Encryption.Enabled = tc.enabled
			cfg.Storage.Encryption.InsecureDisableEncryptionAtRest = tc.optOut

			var err error
			out := captureLogOutput(func() { err = enforceEncryptionAtRestOptOut(cfg) })

			if got := strings.Count(out, warnKey); tc.wantWarn && got != 1 {
				t.Errorf("want the leftover opt-out warning exactly once, got %d in log:\n%s", got, out)
			} else if !tc.wantWarn && got != 0 {
				t.Errorf("unexpected leftover opt-out warning in log:\n%s", out)
			}
			if (err != nil) != tc.wantErr {
				t.Errorf("err = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}
