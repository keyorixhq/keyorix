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

func postureLockoutYAML(body string) string {
	return strings.Replace(postureFixtureYAML, "  require_transport_tls: true\n",
		"  require_transport_tls: true\n  login_lockout:\n"+body, 1)
}

// #6527: a lockout that is on but tuned until it protects nothing.
func TestPostureCommand_WarnsOnLoginLockoutTunedAway(t *testing.T) {
	runPostureWarnCases(t, []postureWarnCase{
		{
			name:        "max_attempts above 20",
			key:         "security.login_lockout.max_attempts",
			past:        postureLockoutYAML("    max_attempts: 21\n"),
			want:        "security.login_lockout.max_attempts is 21, above 20: account lockout gives little brute-force protection; keep it at 10 or below (the built-in default is 5)",
			atThreshold: postureLockoutYAML("    max_attempts: 20\n"),
		},
		{
			name:        "window below 1m",
			key:         "security.login_lockout.window",
			past:        postureLockoutYAML("    window: \"59s\"\n"),
			want:        "security.login_lockout.window is 59s, below 1m0s: failed logins are forgotten after that long, so the lockout is rarely reached; set it to 15m (the built-in default) or more",
			atThreshold: postureLockoutYAML("    window: \"1m\"\n"),
		},
		{
			name:        "base_cooldown below 1m",
			key:         "security.login_lockout.base_cooldown",
			past:        postureLockoutYAML("    base_cooldown: \"1ns\"\n"),
			want:        "security.login_lockout.base_cooldown is 1ns, below 1m0s: a locked account is released almost at once; set it to 1m (the built-in default) or more",
			atThreshold: postureLockoutYAML("    base_cooldown: \"1m\"\n"),
		},
		{
			name:        "max_cooldown below 1m",
			key:         "security.login_lockout.max_cooldown",
			past:        postureLockoutYAML("    max_cooldown: \"30s\"\n"),
			want:        "security.login_lockout.max_cooldown is 30s, below 1m0s: repeated lockouts never last longer than that; set it to 1h (the built-in default) or more",
			atThreshold: postureLockoutYAML("    max_cooldown: \"1m\"\n"),
		},
	})

	// A zero or unparseable duration is not reachable: the config getters replace
	// it with the default, so the server runs the default and nothing is printed.
	t.Run("zero and unparseable durations fall back to the default", func(t *testing.T) {
		for _, line := range postureWarnLines(t, postureLockoutYAML("    window: \"0s\"\n    base_cooldown: \"-5s\"\n    max_cooldown: \"soon\"\n")) {
			assert.NotContains(t, line, "login_lockout")
		}
	})

	// The switched-off lockout is the registry deviation, reported once, there.
	t.Run("disabled lockout is the registry deviation, not a warning", func(t *testing.T) {
		for _, line := range postureWarnLines(t, postureLockoutYAML("    insecure_disable_login_lockout: true\n    max_attempts: 1000\n    window: \"1ns\"\n")) {
			assert.NotContains(t, line, "login_lockout")
		}
	})
}

// #6528: checkpoints that are on but written almost never.
func TestPostureCommand_WarnsOnRareAuditCheckpoints(t *testing.T) {
	runPostureWarnCases(t, []postureWarnCase{{
		name:        "schedule above 24h",
		key:         "audit_checkpoints.schedule",
		past:        postureFixtureYAML + "audit_checkpoints:\n  schedule: \"87600h\"\n",
		want:        "audit_checkpoints.schedule is 87600h0m0s, longer than 24h0m0s: the audit chain is signed and re-verified only that often, so a database writer can rewrite it undetected in between; set it to 24h (the built-in default) or less",
		atThreshold: postureFixtureYAML + "audit_checkpoints:\n  schedule: \"24h\"\n",
	}})

	t.Run("disabled checkpoints are the registry deviation, not a warning", func(t *testing.T) {
		for _, line := range postureWarnLines(t, postureFixtureYAML+"audit_checkpoints:\n  insecure_disable_audit_checkpoints: true\n  schedule: \"87600h\"\n") {
			assert.NotContains(t, line, "audit_checkpoints")
		}
	})
}
