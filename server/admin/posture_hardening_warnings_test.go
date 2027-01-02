package admin

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

// safeHardeningConfig is a config that trips none of the hardening warnings.
func safeHardeningConfig() *config.Config {
	cfg := &config.Config{}
	cfg.Environment = "production"
	cfg.Storage.Type = "postgres"
	cfg.Storage.Database.AuditDurability = string(config.AuditDurabilityStrict)
	cfg.Session.AccessTTL = "30m"
	cfg.Session.AbsoluteTTL = "12h"
	return cfg
}

func hardeningWarnings(cfg *config.Config) *postureReport {
	report := &postureReport{}
	collectHardeningWarnings(cfg, report)
	return report
}

func TestHardeningWarnings_SafeConfigIsQuiet(t *testing.T) {
	report := hardeningWarnings(safeHardeningConfig())
	assert.Empty(t, report.warnings)
	assert.Empty(t, report.deviations)
}

func TestHardeningWarnings_EachFindingIsAWarningWithAFix(t *testing.T) {
	short, none, off := 6, 0, false
	for _, tc := range []struct {
		name   string
		mutate func(*config.Config)
		want   string
		fix    string
	}{
		{"password floor", func(c *config.Config) { c.PasswordPolicy.MinLength = &short }, "password_policy.min_length is 6", "raise it"},
		{"no password history", func(c *config.Config) { c.PasswordPolicy.HistoryCount = &none }, "password_policy.history_count is 0", "set it to 5"},
		{"personal info accepted", func(c *config.Config) { c.PasswordPolicy.RejectPersonalInfo = &off }, "password_policy.reject_personal_info is off", "set it to true"},
		{"admin-tier SSO default role", func(c *config.Config) {
			c.SSO.Providers = []config.SSOProviderConfig{{Name: "okta", AutoProvision: true, DefaultRole: "system_admin"}}
		}, "sso.providers[okta].default_role is system_admin", "use system_viewer"},
		{"lockout after too many attempts", func(c *config.Config) { c.Security.LoginLockout.MaxAttempts = 500 }, "security.login_lockout.max_attempts is 500", "keep it at 10 or below"},
		{"lockout window too short", func(c *config.Config) { c.Security.LoginLockout.Window = "1s" }, "security.login_lockout.window is 1s", "set it to 15m"},
		{"development CORS", func(c *config.Config) { c.Environment = "development" }, "environment: development", "set environment: production"},
		{"non-loopback bind", func(c *config.Config) {
			c.Server.HTTP.Enabled = true
			c.Server.HTTP.Host = "0.0.0.0"
		}, "HTTP listener binds 0.0.0.0", "bind 127.0.0.1 behind a reverse proxy"},
		{"audit durability standard", func(c *config.Config) { c.Storage.Database.AuditDurability = string(config.AuditDurabilityStandard) }, "audit_durability is standard", "audit_durability: strict"},
		{"rare audit checkpoints", func(c *config.Config) { c.AuditCheckpoints.Schedule = "720h" }, "audit_checkpoints.schedule is 720h0m0s", "set it to 24h"},
		{"trusted_proxies trusts everyone", func(c *config.Config) {
			c.Server.GRPC.Enabled = true
			c.Server.GRPC.Host = "127.0.0.1"
			c.Server.GRPC.TrustedProxies = []string{" 0.0.0.0/0 "}
		}, "server.grpc.trusted_proxies contains 0.0.0.0/0", "list only the addresses of your proxies"},
		{"long setup token", func(c *config.Config) { c.CredentialDelivery.SetupTokenTTL = "720h" }, "credential_delivery.setup_token_ttl is 720h0m0s", "set it to 24h"},
		{"long access TTL", func(c *config.Config) { c.Session.AccessTTL = "72h" }, "session.access_ttl is 72h0m0s", "set it to 30m or 1h"},
		{"long absolute TTL", func(c *config.Config) { c.Session.AbsoluteTTL = "720h" }, "session.absolute_ttl is 720h0m0s", "set it to 12h or 24h"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := safeHardeningConfig()
			tc.mutate(cfg)
			report := hardeningWarnings(cfg)
			require.Len(t, report.warnings, 1, "%v", report.warnings)
			assert.Contains(t, report.warnings[0], tc.want)
			assert.Contains(t, report.warnings[0], tc.fix)
			assert.Empty(t, report.deviations, "a hardening warning must never count toward the exit code")
		})
	}
}

// ADR-135 D1: an unset absolute_ttl is the 12h ceiling, so it is not a finding;
// an explicit "0" is reported once, as the registry deviation, not also here.
func TestHardeningWarnings_AbsoluteTTLUnsetIsTheDefaultAndZeroIsADeviation(t *testing.T) {
	cfg := safeHardeningConfig()
	cfg.Session.AbsoluteTTL = ""
	report := hardeningWarnings(cfg)
	assert.Empty(t, report.warnings, "unset absolute_ttl means 12h")

	cfg.Session.AbsoluteTTL = "0"
	assert.Empty(t, hardeningWarnings(cfg).warnings, "the explicit 0 is a registry deviation, not a hardening warning")
	off := false
	for _, s := range config.InsecureSettingsRegistry {
		if s.Name == "session.insecure_disable_absolute_ceiling" {
			off = s.InEffect(cfg)
		}
	}
	assert.True(t, off, "absolute_ttl: \"0\" is in effect as session.insecure_disable_absolute_ceiling")
}

func TestHardeningWarnings_DeprecatedAuditAliasWarnsToo(t *testing.T) {
	cfg := safeHardeningConfig()
	cfg.Storage.Database.AuditDurability = ""
	skip := true
	cfg.Storage.Database.InsecureAuditSkipDurableSync = &skip
	report := hardeningWarnings(cfg)
	require.Len(t, report.warnings, 1)
	assert.Contains(t, report.warnings[0], "insecure_audit_skip_durable_sync")
}

func TestHardeningWarnings_LoopbackBindDoesNotWarn(t *testing.T) {
	cfg := safeHardeningConfig()
	cfg.Server.HTTP.Enabled = true
	cfg.Server.HTTP.Host = "127.0.0.1"
	assert.Empty(t, hardeningWarnings(cfg).warnings)
}
