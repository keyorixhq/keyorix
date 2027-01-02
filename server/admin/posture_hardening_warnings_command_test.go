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

// #6529: settings with no upper bound, each past the point where the control
// it tunes is effectively off.
func TestPostureCommand_WarnsOnUnboundedSettings(t *testing.T) {
	listener := func(name, body string) string {
		return postureFixtureYAML + "server:\n  " + name + ":\n    enabled: true\n" + body
	}
	breakGlass := func(defaultTTL, maxTTL string) string {
		return postureFixtureYAML + "break_glass:\n  enabled: true\n  emergency_role: project_developer\n  default_ttl: \"" + defaultTTL + "\"\n  max_ttl: \"" + maxTTL + "\"\n"
	}
	oidc := func(age int) string {
		return postureFixtureYAML + fmt.Sprintf("oidc:\n  enabled: true\n  issuers:\n    - name: ci\n      issuer: \"https://ci.example.com\"\n      jwks_uri: \"https://ci.example.com/jwks\"\n      audiences: [\"keyorix\"]\n      max_token_age_seconds: %d\n", age)
	}
	stepUp := func(minutes int) string {
		return postureFixtureYAML + fmt.Sprintf("classification:\n  restricted_requires_mfa_stepup: true\n  restricted_mfa_stepup_window_minutes: %d\n", minutes)
	}
	runPostureWarnCases(t, []postureWarnCase{
		{
			name:        "HTTP trusted_proxies trusts every address",
			key:         "server.http.trusted_proxies",
			past:        listener("http", "    trusted_proxies: [\"10.0.0.5/32\", \"0.0.0.0/0\"]\n"),
			want:        "server.http.trusted_proxies contains 0.0.0.0/0, which matches every address: any client can forge X-Forwarded-For and bypass per-IP rate limits; list only the addresses of your proxies",
			atThreshold: listener("http", "    trusted_proxies: [\"10.0.0.5/32\", \"10.0.0.0/8\"]\n"),
		},
		{
			name:        "gRPC trusted_proxies trusts every IPv6 address",
			key:         "server.grpc.trusted_proxies",
			past:        listener("grpc", "    trusted_proxies: [\"::/0\"]\n"),
			want:        "server.grpc.trusted_proxies contains ::/0, which matches every address: any client can forge X-Forwarded-For and bypass per-IP rate limits; list only the addresses of your proxies",
			atThreshold: listener("grpc", "    trusted_proxies: [\"fd00::/8\"]\n"),
		},
		{
			name:        "HTTP requests_per_second above 1000",
			key:         "server.http.ratelimit",
			past:        listener("http", "    ratelimit:\n      enabled: true\n      requests_per_second: 1001\n      burst: 100\n"),
			want:        "server.http.ratelimit.requests_per_second is 1001, above 1000: rate limiting is effectively off; keep it near the built-in default (50)",
			atThreshold: listener("http", "    ratelimit:\n      enabled: true\n      requests_per_second: 1000\n      burst: 1000\n"),
		},
		{
			name:        "gRPC burst above 1000",
			key:         "server.grpc.ratelimit",
			past:        listener("grpc", "    ratelimit:\n      enabled: true\n      requests_per_second: 25\n      burst: 1001\n"),
			want:        "server.grpc.ratelimit.burst is 1001, above 1000: rate limiting is effectively off; keep it near the built-in default (50)",
			atThreshold: listener("grpc", "    ratelimit:\n      enabled: true\n      requests_per_second: 1000\n      burst: 1000\n"),
		},
		{
			name:        "break_glass.max_ttl above 24h",
			key:         "break_glass.max_ttl",
			past:        breakGlass("4h", "25h"),
			want:        "break_glass.max_ttl is 25h0m0s, longer than 24h0m0s: an emergency grant can stay active that long without re-approval; set it to 24h (the built-in default) or less",
			atThreshold: breakGlass("4h", "24h"),
		},
		{
			name: "break_glass.default_ttl above 24h",
			key:  "break_glass.default_ttl",
			past: breakGlass("25h", "48h"),
			want: "break_glass.default_ttl is 25h0m0s, longer than 24h0m0s: an emergency grant with no requested duration stays active that long; set it to 4h (the built-in default)",
			// The ceiling caps the default, so a long default under a 24h ceiling grants 24h.
			atThreshold: breakGlass("100h", "24h"),
		},
		{
			name:        "OIDC max_token_age_seconds above a day",
			key:         "max_token_age_seconds",
			past:        oidc(86401),
			want:        "oidc.issuers[https://ci.example.com].max_token_age_seconds is 86401, above 86400: old federated tokens stay replayable that long; set it to 86400 (the built-in default) or less",
			atThreshold: oidc(86400),
		},
		{
			name:        "MFA step-up window above an hour",
			key:         "restricted_mfa_stepup_window_minutes",
			past:        stepUp(61),
			want:        "classification.restricted_mfa_stepup_window_minutes is 61, above 60: one MFA check unlocks restricted secrets for that long; set it to 15 (the built-in default)",
			atThreshold: stepUp(60),
		},
		{
			name:        "setup token TTL above 7 days",
			key:         "credential_delivery.setup_token_ttl",
			past:        postureFixtureYAML + "credential_delivery:\n  setup_token_ttl: \"169h\"\n",
			want:        "credential_delivery.setup_token_ttl is 169h0m0s, longer than 168h0m0s (7 days): a leaked setup link stays usable that long; set it to 24h (the built-in default)",
			atThreshold: postureFixtureYAML + "credential_delivery:\n  setup_token_ttl: \"168h\"\n",
		},
		{
			name:        "dynamic secret lease above 90 days",
			key:         "dynamic_secrets.max_lease_ttl",
			past:        postureFixtureYAML + "dynamic_secrets:\n  max_lease_ttl: \"2161h\"\n",
			want:        "dynamic_secrets.max_lease_ttl is 2161h0m0s, longer than 2160h0m0s (90 days): a generated database credential can live that long; set it to 2160h (the built-in default) or less",
			atThreshold: postureFixtureYAML + "dynamic_secrets:\n  max_lease_ttl: \"2160h\"\n",
		},
	})

	// A feature that is switched off has no effect, whatever its values say.
	t.Run("switched-off features print nothing", func(t *testing.T) {
		off := postureFixtureYAML +
			"server:\n  grpc:\n    enabled: false\n    trusted_proxies: [\"0.0.0.0/0\"]\n    ratelimit:\n      enabled: true\n      requests_per_second: 5000\n      burst: 5000\n" +
			"break_glass:\n  enabled: false\n  max_ttl: \"8760h\"\n  default_ttl: \"8760h\"\n" +
			"oidc:\n  enabled: false\n  issuers:\n    - name: ci\n      issuer: \"https://ci.example.com\"\n      max_token_age_seconds: 31536000\n" +
			"classification:\n  restricted_requires_mfa_stepup: false\n  restricted_mfa_stepup_window_minutes: 100000\n"
		for _, line := range postureWarnLines(t, off) {
			for _, key := range []string{"trusted_proxies", "ratelimit", "break_glass", "max_token_age_seconds", "restricted_mfa_stepup_window_minutes"} {
				assert.NotContains(t, line, key)
			}
		}
	})
}
