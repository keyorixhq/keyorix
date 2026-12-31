package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/pkg/licenseverify"
)

// LICENSE-HARDEN-1 F5: `bundle import` and `license install/status` judge with the server's
// grace period and conversion.

// TestBundleImportLicence_ServerConfigGrace is F5: the CLI judges with the server's
// license.grace_hours, through the server's conversion (capped at 90 days).
func TestBundleImportLicence_ServerConfigGrace(t *testing.T) {
	newBundleCLIFixture(t, "1.0.0")
	now := time.Now()
	setBundleVar(t, &bundleBuildFloor, func() time.Time { return time.Time{} })
	writeConf := func(body string) string {
		p := filepath.Join(t.TempDir(), "keyorix.yaml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	useLicence(t, now.Add(-400*24*time.Hour), now.Add(-20*24*time.Hour)) // 20 days past its end

	if _, err := checkLicence(t); err == nil {
		t.Fatal("premise: the default 14-day grace is over")
	}
	bundleImportServerConf = writeConf("server:\n  http_port: 8080\nlicense:\n  path: /etc/keyorix/license.jwt\n  grace_hours: 720\n")
	if _, err := checkLicence(t); err != nil {
		t.Fatalf("the server's 30-day grace must be used: %v", err)
	}
	bundleImportServerConf = writeConf("server:\n  http_port: 8080\n")
	if _, err := checkLicence(t); err == nil {
		t.Fatal("a config without license.grace_hours means the default 14 days")
	}

	useLicence(t, now.Add(-400*24*time.Hour), now.Add(-100*24*time.Hour))
	bundleImportServerConf = writeConf("license:\n  grace_hours: 99999\n")
	if _, err := checkLicence(t); err == nil {
		t.Fatal("grace_hours above the cap is the cap (90 days), as on the server")
	}

	for name, path := range map[string]string{"missing": filepath.Join(t.TempDir(), "absent.yaml"), "not yaml": writeConf("license: [grace_hours: :")} {
		bundleImportServerConf = path
		if _, err := checkLicence(t); err == nil || !strings.Contains(err.Error(), "--server-config") {
			t.Fatalf("%s --server-config must be an error naming the flag: %v", name, err)
		}
	}
}

// TestGraceOf_IsTheServerConversion: `license install/status --grace-hours` use the server's
// conversion, cap included (before LICENSE-HARDEN-1 the CLI did not cap).
func TestGraceOf_IsTheServerConversion(t *testing.T) {
	for _, h := range []int{-1, 0, 1, 336, licenseverify.MaxGraceHours, licenseverify.MaxGraceHours + 1, 100000} {
		if graceOf(h) != licenseverify.GraceFromHours(h) {
			t.Fatalf("graceOf(%d) = %s, server = %s", h, graceOf(h), licenseverify.GraceFromHours(h))
		}
	}
}
