package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/pkg/licenseverify"
	"github.com/keyorixhq/keyorix/pkg/trust"
)

// TestLicenseIssue_RefusesUnboundFeatureLicence: license-issue refuses a feature-granting
// licence without --deployment-id before it reads the signing key, so no key is needed
// here (the key path does not exist) and nothing is written.
func TestLicenseIssue_RefusesUnboundFeatureLicence(t *testing.T) {
	dir := t.TempDir()
	args := []string{
		"--licensee", "Proof Ltd", "--features", "airgap_updates", "--days", "90",
		"--key-id", "license-test", "--sign-key", filepath.Join(dir, "absent.pem"),
		"--out", filepath.Join(dir, "out.lic"),
	}
	err := licenseIssue(args)
	if err == nil || !strings.Contains(err.Error(), "deployment_id") {
		t.Fatalf("err = %v, want a refusal naming deployment_id", err)
	}

	// --unbound is the explicit opt-out for proof and test tokens: the policy passes and
	// the run proceeds to read the (absent) key. The proof keys have no key line, so the
	// key-end waiver goes with it.
	err = licenseIssue(append([]string{"--unbound", "--no-key-end-check"}, args...))
	if err == nil || !strings.Contains(err.Error(), "read signing key") {
		t.Fatalf("--unbound: err = %v, want it to pass the binding check and fail reading the absent key", err)
	}

	// A bound licence passes the policy and fails only on the absent key.
	kf := filepath.Join(dir, "license.pub")
	writeKeyLine(t, kf, "license-test", "2090-06-30")
	err = licenseIssue(append([]string{"--deployment-id", "dep-1", "--key-file", kf}, args...))
	if err == nil || !strings.Contains(err.Error(), "read signing key") {
		t.Fatalf("bound: err = %v, want it to pass the binding check and fail reading the absent key", err)
	}

	// An already-expired proof token (--days < 0) passes the policy too: issued_at must not
	// land after not_after.
	expired := []string{
		"--unbound", "--no-key-end-check", "--licensee", "Proof Ltd", "--features", "airgap_updates", "--days", "-60",
		"--key-id", "license-test", "--sign-key", filepath.Join(dir, "absent.pem"),
		"--out", filepath.Join(dir, "expired.lic"),
	}
	err = licenseIssue(expired)
	if err == nil || !strings.Contains(err.Error(), "read signing key") {
		t.Fatalf("--unbound --days -60: err = %v, want it to pass the issuing policy and fail reading the absent key", err)
	}

	// The binding hint is for the binding error only.
	err = licenseIssue(args)
	if err == nil || !strings.Contains(err.Error(), "--unbound") {
		t.Fatalf("unbound feature licence: err = %v, want the --unbound hint", err)
	}
}

// TestLicenseIssue_NegativeDaysIssuesAnExpiredToken: the air-gap proof's expired.lic
// (--days -60 --unbound) must be signed and must evaluate as expired, not invalid: the
// clock check in Evaluate runs before the expiry check and rejects a clock before issued_at.
func TestLicenseIssue_NegativeDaysIssuesAnExpiredToken(t *testing.T) {
	dir := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("genkey: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPath := filepath.Join(dir, "license.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	out := filepath.Join(dir, "expired.lic")
	err = licenseIssue([]string{
		"--unbound", "--no-key-end-check", "--licensee", "Proof Ltd", "--plan", "air-gap", "--features", "airgap_updates",
		"--days", "-60", "--key-id", "license-test", "--sign-key", keyPath, "--out", out,
	})
	if err != nil {
		t.Fatalf("licenseIssue: %v", err)
	}
	tok, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read token: %v", err)
	}
	reg := trust.NewRegistry()
	if err := reg.Add(trust.PurposeLicense, "license-test", pub); err != nil {
		t.Fatalf("reg.Add: %v", err)
	}
	st := licenseverify.Evaluate(string(tok), reg, "", time.Now(), 0)
	if st.State != licenseverify.StateExpired {
		t.Fatalf("state = %s (%s), want %s", st.State, st.Reason, licenseverify.StateExpired)
	}
	if st.HasFeature("airgap_updates") {
		t.Fatal("an expired licence must not grant its feature")
	}
}
