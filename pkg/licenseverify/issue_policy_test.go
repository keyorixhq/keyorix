package licenseverify

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/pkg/trust"
)

// TestMaxGraceIsNinetyDays pins the cap the config validation and the CLI flag text name.
func TestMaxGraceIsNinetyDays(t *testing.T) {
	if MaxGrace != 90*24*time.Hour || MaxGraceHours != 2160 {
		t.Fatalf("MaxGrace = %s (%d h), want 90 days (2160 h)", MaxGrace, MaxGraceHours)
	}
}

// TestCheckIssuePolicy: the issuing tool refuses a feature-granting licence that is not
// bound to a deployment, and a licence without issued_at (the verifier's clock check needs
// it). A featureless licence grants nothing and may stay unbound.
func TestCheckIssuePolicy(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	ok := License{Licensee: "ACME", KeyID: "k", Features: []string{FeatureAirgapUpdates}, DeploymentID: "dep-1", IssuedAt: now, NotAfter: now.Add(time.Hour)}
	if err := CheckIssuePolicy(ok); err != nil {
		t.Fatalf("bound licence refused: %v", err)
	}
	bare := ok
	bare.Features, bare.DeploymentID = nil, ""
	if err := CheckIssuePolicy(bare); err != nil {
		t.Fatalf("featureless unbound licence refused: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*License)
		want string
	}{
		{"features without deployment_id", func(l *License) { l.DeploymentID = "" }, "deployment_id"},
		{"blank deployment_id", func(l *License) { l.DeploymentID = "  " }, "deployment_id"},
		{"no issued_at", func(l *License) { l.IssuedAt = time.Time{} }, "issued_at"},
		{"issued_at after not_after", func(l *License) { l.IssuedAt = l.NotAfter.Add(time.Second) }, "issued_at"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := ok
			tc.edit(&l)
			err := CheckIssuePolicy(l)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want a refusal naming %s", err, tc.want)
			}
		})
	}
}

// TestIssueChecked applies the policy before signing: a refused licence yields no token.
func TestIssueChecked(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0).UTC()
	key := trust.KeyInfo{Purpose: trust.PurposeLicense, KeyID: "k", PublicKey: pub, ValidUntil: now.AddDate(1, 0, 0).Truncate(24 * time.Hour)}
	lic := License{Licensee: "ACME", KeyID: "k", Features: []string{FeatureAirgapUpdates}, IssuedAt: now, NotAfter: now.Add(time.Hour)}
	if tok, err := IssueChecked(lic, key, priv, now); err == nil || tok != "" {
		t.Fatalf("unbound feature licence: token %q, err %v; want a refusal and no token", tok, err)
	}
	lic.DeploymentID = "dep-1"
	if tok, err := IssueChecked(lic, key, priv, now); err != nil || tok == "" {
		t.Fatalf("bound licence: token %q, err %v", tok, err)
	}
}
