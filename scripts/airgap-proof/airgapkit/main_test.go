package main

import (
	"path/filepath"
	"strings"
	"testing"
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
	// the run proceeds to read the (absent) key.
	err = licenseIssue(append([]string{"--unbound"}, args...))
	if err == nil || !strings.Contains(err.Error(), "read signing key") {
		t.Fatalf("--unbound: err = %v, want it to pass the binding check and fail reading the absent key", err)
	}

	// A bound licence passes the policy and fails only on the absent key.
	err = licenseIssue(append([]string{"--deployment-id", "dep-1"}, args...))
	if err == nil || !strings.Contains(err.Error(), "read signing key") {
		t.Fatalf("bound: err = %v, want it to pass the binding check and fail reading the absent key", err)
	}
}
