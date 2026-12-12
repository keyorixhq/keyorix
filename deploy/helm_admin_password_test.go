package deploy

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// #5330: secret.yaml refuses an auth.adminPassword the server's admin-bootstrap policy
// (rules.DefaultPasswordPolicy()) would reject at first boot. Length and personal-info
// were already mirrored; this covers the four character classes. Each refusal names
// the rule, so the operator sees which one to fix.
//
// Renders, does not run a pod (a cluster check is pending the e2e VM). Skips when helm
// is not installed, like the other chart tests.

func adminPasswordHelm(t *testing.T, sets ...string) (string, error) {
	t.Helper()
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm not installed -- skipping chart render check")
	}
	args := []string{"template", "kx", filepath.FromSlash("../deploy/helm/keyorix"), "-s", "templates/secret.yaml",
		"--set", "auth.masterPassword=x", "--set", "postgresql.auth.password=x"}
	for _, s := range sets {
		args = append(args, "--set-string", s)
	}
	out, err := exec.Command("helm", args...).CombinedOutput() //nolint:gosec // fixed binary, chart path and flags
	return string(out), err
}

func TestHelmAdminPassword_ComplexityRules(t *testing.T) {
	cases := []struct {
		name string
		pw   string
		want string // the rule the failure must name
	}{
		{"no uppercase", "abcdefgh-ijklmn-0123", "an uppercase letter"},
		{"no lowercase", "ABCDEFGH-IJKLMN-0123", "a lowercase letter"},
		{"no digit", "Abcdefgh-ijklmn-opqr", "a digit"},
		{"no special", "Abcdefgh0ijklmn0pqr", "a special character"},
	}
	for _, tc := range cases {
		t.Run("refused: "+tc.name, func(t *testing.T) {
			out, err := adminPasswordHelm(t, "auth.adminPassword="+tc.pw)
			if err == nil {
				t.Fatalf("render must fail for %q:\n%s", tc.pw, out)
			}
			if !strings.Contains(out, "auth.adminPassword must contain "+tc.want) {
				t.Errorf("failure should say auth.adminPassword must contain %q:\n%s", tc.want, out)
			}
		})
	}

	t.Run("accepted: all four classes", func(t *testing.T) {
		out, err := adminPasswordHelm(t, "auth.adminPassword=Abcdefgh-ijklmn-0123")
		if err != nil {
			t.Fatalf("a compliant password must render: %v\n%s", err, out)
		}
		if !strings.Contains(out, "KEYORIX_ADMIN_PASSWORD") {
			t.Errorf("the Secret should carry KEYORIX_ADMIN_PASSWORD:\n%s", out)
		}
	})
	t.Run("accepted: a space counts as special, like the server", func(t *testing.T) {
		if out, err := adminPasswordHelm(t, "auth.adminPassword=Abcdefgh ijklmn 0123"); err != nil {
			t.Fatalf("the server counts a space as special; the chart must too: %v\n%s", err, out)
		}
	})
	t.Run("accepted: no admin password set", func(t *testing.T) {
		if out, err := adminPasswordHelm(t); err != nil {
			t.Fatalf("auth.adminPassword is optional: %v\n%s", err, out)
		}
	})
}
