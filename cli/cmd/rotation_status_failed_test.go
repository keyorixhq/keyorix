package cmd

import (
	"testing"

	"github.com/keyorixhq/keyorix/cli/internal/apiclient"
)

// COMMUNITY-FIXES-3 item 3: `rotation status` shows FAILED, not OVERDUE, for a secret whose
// last automatic rotation attempt failed.
func TestRotStatusLabel_FailedRotationReadsFailedNotOverdue(t *testing.T) {
	yes, no := true, false
	days := 3
	cases := []struct {
		name       string
		e          apiclient.RotationPolicyEvaluation
		wantStatus string
		wantDays   string
		wantOK     bool
	}{
		{"overdue, never failed", apiclient.RotationPolicyEvaluation{IsOverdue: &yes, DaysOverdue: &days}, "OVERDUE", "3 over", true},
		{"overdue and failed", apiclient.RotationPolicyEvaluation{IsOverdue: &yes, DaysOverdue: &days, LastRotationFailed: &yes}, "FAILED", "3 over", true},
		{"approaching is never FAILED (never attempted)", apiclient.RotationPolicyEvaluation{IsApproaching: &yes, DaysOverdue: &days, LastRotationFailed: &yes}, "approaching", "-3 left", true},
		{"approaching only", apiclient.RotationPolicyEvaluation{IsApproaching: &yes, DaysOverdue: &days}, "approaching", "-3 left", true},
		{"failed flag false", apiclient.RotationPolicyEvaluation{IsOverdue: &yes, DaysOverdue: &days, LastRotationFailed: &no}, "OVERDUE", "3 over", true},
		{"fine secret is not listed", apiclient.RotationPolicyEvaluation{}, "", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			status, d, ok := rotEvalStatusLabel(c.e)
			if status != c.wantStatus || d != c.wantDays || ok != c.wantOK {
				t.Fatalf("got (%q, %q, %v), want (%q, %q, %v)", status, d, ok, c.wantStatus, c.wantDays, c.wantOK)
			}
		})
	}
}
