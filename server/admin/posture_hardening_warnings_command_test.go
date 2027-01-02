package admin

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// postureWarnLines runs `admin validate --posture` on a config file loaded the
// way the command loads it and returns the lines of its WARN section.
func postureWarnLines(t *testing.T, yamlBody string) []string {
	t.Helper()
	cfgPath, cfg := writePostureFixture(t, yamlBody, 0600)
	out, _ := captureStdout(t, func() error { return runAdminValidatePosture(cfg, cfgPath) })
	var warns []string
	for line := range strings.SplitSeq(out, "\n") {
		if rest, ok := strings.CutPrefix(line, "  ! "); ok {
			warns = append(warns, rest)
		}
	}
	return warns
}

// postureWarnCase is one setting: past names the config that must print want,
// atThreshold the config at the threshold, which must print no line about key.
type postureWarnCase struct {
	name        string
	key         string
	past        string
	want        string
	atThreshold string
}

func runPostureWarnCases(t *testing.T, cases []postureWarnCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Contains(t, postureWarnLines(t, tc.past), tc.want)
			for _, line := range postureWarnLines(t, tc.atThreshold) {
				assert.NotContains(t, line, tc.key, "a value at the threshold must print no warning")
			}
		})
	}
}

// The fixture alone prints none of the warnings these tests add.
func TestPostureCommand_FixtureHasNoGapWarnings(t *testing.T) {
	for _, line := range postureWarnLines(t, postureFixtureYAML) {
		for _, key := range []string{"history_count", "reject_personal_info", "default_role", "login_lockout", "audit_checkpoints",
			"trusted_proxies", "ratelimit", "break_glass", "max_token_age_seconds", "restricted_mfa_stepup_window_minutes",
			"setup_token_ttl", "max_lease_ttl"} {
			assert.NotContains(t, line, key)
		}
	}
}

// #6525: the two password_policy settings that switch a check off.
func TestPostureCommand_WarnsOnPasswordPolicyChecksSwitchedOff(t *testing.T) {
	runPostureWarnCases(t, []postureWarnCase{
		{
			name:        "history_count 0",
			key:         "password_policy.history_count",
			past:        postureFixtureYAML + "password_policy:\n  history_count: 0\n",
			want:        "password_policy.history_count is 0: users can reuse their previous passwords; set it to 5 (the built-in default) or more",
			atThreshold: postureFixtureYAML + "password_policy:\n  history_count: 1\n",
		},
		{
			name:        "reject_personal_info false",
			key:         "password_policy.reject_personal_info",
			past:        postureFixtureYAML + "password_policy:\n  reject_personal_info: false\n",
			want:        "password_policy.reject_personal_info is off: passwords containing the user name or e-mail are accepted; remove it or set it to true",
			atThreshold: postureFixtureYAML + "password_policy:\n  reject_personal_info: true\n",
		},
	})
}

func postureSSOYAML(autoProvision bool, defaultRole string) string {
	return postureFixtureYAML + fmt.Sprintf(`sso:
  enabled: true
  providers:
    - name: okta
      issuer: "https://idp.example.com"
      client_id: keyorix
      redirect_url: "https://keyorix.example.com/auth/sso/okta/callback"
      auto_provision: %t
      default_role: %s
`, autoProvision, defaultRole)
}

// #6526: a JIT default_role that makes every new SSO user an administrator.
func TestPostureCommand_WarnsOnAdminTierSSODefaultRole(t *testing.T) {
	var cases []postureWarnCase
	for _, role := range []string{"super_admin", "admin", "system_admin"} {
		cases = append(cases, postureWarnCase{
			name:        role,
			key:         "default_role",
			past:        postureSSOYAML(true, role),
			want:        "sso.providers[okta].default_role is " + role + ", an admin-tier role: every JIT-provisioned SSO user becomes an administrator; use system_viewer",
			atThreshold: postureSSOYAML(true, "system_viewer"),
		})
	}
	runPostureWarnCases(t, cases)

	t.Run("no JIT provisioning, no grant, no warning", func(t *testing.T) {
		for _, line := range postureWarnLines(t, postureSSOYAML(false, "system_admin")) {
			assert.NotContains(t, line, "default_role")
		}
	})
}
