package cmd

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/keyorix/pkg/licenseverify"
)

// LICENSE-TAILS-1: `license install/status --server-config` read license.grace_hours and
// license.deployment_id as `bundle import` does; a named file that cannot be read is an error.

func writeServerConf(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "keyorix.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// setGraceHoursFlag marks --grace-hours as given on cmd for the test, as cobra does on parse.
func setGraceHoursFlag(t *testing.T, cmd *cobra.Command, v string) {
	t.Helper()
	f := cmd.Flags().Lookup("grace-hours")
	old := f.Value.String()
	if err := cmd.Flags().Set("grace-hours", v); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Value.Set(old); f.Changed = false })
}

// TestLicenseJudgement_ServerConfig: both commands take grace and deployment id from the
// server config through the same conversion as `bundle import`.
func TestLicenseJudgement_ServerConfig(t *testing.T) {
	conf := writeServerConf(t, "server:\n  http_port: 8080\nlicense:\n  grace_hours: 720\n  deployment_id: dep-prod\n")
	for _, c := range []*cobra.Command{licenseInstallCmd, licenseStatusCmd} {
		dep, grace, err := licenseJudgement(c, conf, "", 0)
		if err != nil || dep != "dep-prod" || grace != 720*time.Hour {
			t.Fatalf("%s: got (%q, %s, %v), want (dep-prod, 720h)", c.Name(), dep, grace, err)
		}
		dep, _, err = licenseJudgement(c, conf, "dep-prod", 0)
		if err != nil || dep != "dep-prod" {
			t.Fatalf("%s: a matching --deployment-id: (%q, %v)", c.Name(), dep, err)
		}
		if _, grace, _ := licenseJudgement(c, writeServerConf(t, "license:\n  grace_hours: 99999\n"), "", 0); grace != licenseverify.GraceFromHours(licenseverify.MaxGraceHours) {
			t.Fatalf("%s: grace_hours above the cap must be the cap, got %s", c.Name(), grace)
		}
		dep, grace, err = licenseJudgement(c, writeServerConf(t, "server:\n  http_port: 8080\n"), "dep-flag", 0)
		if err != nil || dep != "dep-flag" || grace != licenseverify.DefaultGrace {
			t.Fatalf("%s: a config without a license section: (%q, %s, %v)", c.Name(), dep, grace, err)
		}
		dep, grace, err = licenseJudgement(c, "", "dep-flag", 48)
		if err != nil || dep != "dep-flag" || grace != 48*time.Hour {
			t.Fatalf("%s: without --server-config the flags decide: (%q, %s, %v)", c.Name(), dep, grace, err)
		}
	}
}

// TestLicenseJudgement_Refusals: an unreadable or unparsable named config, a --deployment-id
// that differs from the config's, and --grace-hours next to --server-config are errors, never
// a silent default.
func TestLicenseJudgement_Refusals(t *testing.T) {
	conf := writeServerConf(t, "license:\n  grace_hours: 720\n  deployment_id: dep-prod\n")
	for _, c := range []*cobra.Command{licenseInstallCmd, licenseStatusCmd} {
		for name, path := range map[string]string{
			"missing":  filepath.Join(t.TempDir(), "absent.yaml"),
			"not yaml": writeServerConf(t, "license: [grace_hours: :"),
			"a dir":    t.TempDir(),
		} {
			if _, _, err := licenseJudgement(c, path, "", 0); err == nil || !strings.Contains(err.Error(), "--server-config") {
				t.Fatalf("%s: %s --server-config must be an error naming the flag: %v", c.Name(), name, err)
			}
		}
		if _, _, err := licenseJudgement(c, conf, "dep-other", 0); err == nil || !strings.Contains(err.Error(), "differs from license.deployment_id") {
			t.Fatalf("%s: a conflicting --deployment-id must be refused: %v", c.Name(), err)
		}
	}
	setGraceHoursFlag(t, licenseStatusCmd, "48")
	if _, _, err := licenseJudgement(licenseStatusCmd, conf, "", 48); err == nil || !strings.Contains(err.Error(), "not both") {
		t.Fatalf("--grace-hours with --server-config must be refused: %v", err)
	}
}

// TestLicenseCommands_ServerConfigErrorsReachTheUser: the commands themselves fail on an
// unreadable --server-config, and install writes nothing.
func TestLicenseCommands_ServerConfigErrorsReachTheUser(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent.yaml")
	setBundleVar(t, &licenseStatusServerConf, missing)
	setBundleVar(t, &licenseStatusFile, "")
	var err error
	captureStdout(t, func() { err = runLicenseStatus(licenseStatusCmd, nil) })
	if err == nil || !strings.Contains(err.Error(), "--server-config") {
		t.Fatalf("license status with a missing --server-config: %v", err)
	}

	tok := filepath.Join(t.TempDir(), "license.jwt")
	if err := os.WriteFile(tok, []byte("not-a-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "installed.jwt")
	setBundleVar(t, &licenseInstallServerConf, missing)
	setBundleVar(t, &licenseInstallDest, dest)
	captureStdout(t, func() { err = runLicenseInstall(licenseInstallCmd, []string{tok}) })
	if err == nil || !strings.Contains(err.Error(), "--server-config") {
		t.Fatalf("license install with a missing --server-config: %v", err)
	}
	if _, serr := os.Stat(dest); !os.IsNotExist(serr) {
		t.Fatalf("install must write nothing: %v", serr)
	}
}

// TestBundleImportLicence_ServerConfigDeployment: `bundle import --server-config` checks a
// deployment-bound licence against the config's license.deployment_id when --deployment-id is
// not given, and refuses a --deployment-id that differs from it.
func TestBundleImportLicence_ServerConfigDeployment(t *testing.T) {
	newBundleCLIFixture(t, "1.0.0")
	setBundleVar(t, &bundleBuildFloor, func() time.Time { return time.Time{} })
	licPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x43}, ed25519.SeedSize))
	token, err := licenseverify.Issue(licenseverify.License{
		Licensee: "test", Plan: "test-plan", Features: []string{licenseverify.FeatureAirgapUpdates},
		IssuedAt: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(30 * 24 * time.Hour), KeyID: "lic-test", DeploymentID: "dep-prod",
	}, licPriv)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "license.jwt")
	if err := os.WriteFile(p, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	setBundleVar(t, &bundleImportLicense, p)
	setBundleVar(t, &bundleImportDeployment, "")
	setBundleVar(t, &bundleImportServerConf, writeServerConf(t, "license:\n  deployment_id: dep-other\n"))
	if _, err := checkLicence(t); err == nil {
		t.Fatal("premise: a licence bound to dep-prod does not grant on dep-other")
	}
	bundleImportServerConf = writeServerConf(t, "license:\n  deployment_id: dep-prod\n")
	if _, err := checkLicence(t); err != nil {
		t.Fatalf("the config's license.deployment_id must be used: %v", err)
	}
	bundleImportDeployment = "dep-other"
	if _, err := checkLicence(t); err == nil || !strings.Contains(err.Error(), "differs from license.deployment_id") {
		t.Fatalf("a --deployment-id that differs from the config must be refused: %v", err)
	}
}
