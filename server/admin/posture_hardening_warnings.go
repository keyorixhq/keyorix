package admin

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core/rules"
	"github.com/keyorixhq/keyorix/internal/netutil"
)

// Thresholds for the hardening warnings. They are advice, not the secure
// baseline: a config past them still passes `admin validate --posture`.
const (
	warnMinPasswordLength = 12
	warnMaxAccessTTL      = 24 * time.Hour
	warnMaxAbsoluteTTL    = 7 * 24 * time.Hour

	warnMaxLockoutAttempts = 20
	warnMinLockoutDuration = time.Minute

	warnMaxCheckpointInterval = 24 * time.Hour
)

// collectHardeningWarnings adds the settings an operator usually wants to
// know about but that are not deviations: each is a warning with a one-line
// fix, never counted toward the exit code.
func collectHardeningWarnings(cfg *config.Config, report *postureReport) {
	warnPasswordPolicyFloor(cfg, report)
	warnSSOAdminDefaultRole(cfg, report)
	warnLoginLockoutTunedAway(cfg, report)
	warnDevelopmentCORS(cfg, report)
	warnNonLoopbackBind(cfg, report)
	warnAuditDurabilityStandard(cfg, report)
	warnRareAuditCheckpoints(cfg, report)
	warnSessionTTLs(cfg, report)
}

func warnPasswordPolicyFloor(cfg *config.Config, report *postureReport) {
	r := ResolvePasswordPolicy(cfg.PasswordPolicy)
	if r.MinLength < warnMinPasswordLength {
		report.warn(fmt.Sprintf("password_policy.min_length is %d, below %d: raise it (the built-in default is %d)",
			r.MinLength, warnMinPasswordLength, rules.DefaultPasswordPolicy().MinLength))
	}
	if !r.RejectCommonPasswords {
		report.warn("password_policy.reject_common_passwords is off: remove it or set it to true to refuse common passwords")
	}
	if !r.RejectPersonalInfo {
		report.warn("password_policy.reject_personal_info is off: passwords containing the user name or e-mail are accepted; remove it or set it to true")
	}
	if r.HistoryCount <= 0 {
		report.warn(fmt.Sprintf("password_policy.history_count is %d: users can reuse their previous passwords; set it to %d (the built-in default) or more",
			r.HistoryCount, rules.DefaultPasswordPolicy().HistoryCount))
	}
}

// ssoAdminDefaultRoles are the built-in install-wide administrator roles. A
// project role such as project_admin is not listed: JIT provisioning refuses a
// project-only default_role, so it grants nothing.
var ssoAdminDefaultRoles = []string{"super_admin", "admin", "system_admin"}

// warnSSOAdminDefaultRole reports a provider that JIT-creates accounts and
// gives each of them an administrator role. auto_provision itself is the
// registry entry sso.providers.insecure_auto_provision_sso_users.
func warnSSOAdminDefaultRole(cfg *config.Config, report *postureReport) {
	for _, p := range cfg.SSO.Providers {
		role := strings.TrimSpace(p.DefaultRole)
		if !p.AutoProvision || !slices.Contains(ssoAdminDefaultRoles, role) {
			continue
		}
		report.warn(fmt.Sprintf("sso.providers[%s].default_role is %s, an admin-tier role: every JIT-provisioned SSO user becomes an administrator; use system_viewer",
			p.Name, role))
	}
}

// warnLoginLockoutTunedAway reports a lockout that is on but set so loosely that
// it stops nothing. The switched-off lockout is the registry entry
// security.login_lockout.insecure_disable_login_lockout. A zero or unparseable
// duration never gets here: the getters replace it with the default.
func warnLoginLockoutTunedAway(cfg *config.Config, report *postureReport) {
	l := cfg.Security.LoginLockout
	if l.Disabled {
		return
	}
	if n := l.GetMaxAttempts(); n > warnMaxLockoutAttempts {
		report.warn(fmt.Sprintf("security.login_lockout.max_attempts is %d, above %d: account lockout gives little brute-force protection; keep it at 10 or below (the built-in default is 5)",
			n, warnMaxLockoutAttempts))
	}
	for _, d := range []struct {
		key    string
		value  time.Duration
		effect string
	}{
		{"window", l.GetWindow(), "failed logins are forgotten after that long, so the lockout is rarely reached; set it to 15m (the built-in default) or more"},
		{"base_cooldown", l.GetBaseCooldown(), "a locked account is released almost at once; set it to 1m (the built-in default) or more"},
		{"max_cooldown", l.GetMaxCooldown(), "repeated lockouts never last longer than that; set it to 1h (the built-in default) or more"},
	} {
		if d.value < warnMinLockoutDuration {
			report.warn(fmt.Sprintf("security.login_lockout.%s is %s, below %s: %s", d.key, d.value, warnMinLockoutDuration, d.effect))
		}
	}
}

func warnDevelopmentCORS(cfg *config.Config, report *postureReport) {
	if cfg.Environment == "development" {
		report.warn("environment: development allows browser requests from http://localhost:3000/5173 (CORS), and ignores server.http.allowed_origins: set environment: production (or staging) on a real install")
	}
}

func warnNonLoopbackBind(cfg *config.Config, report *postureReport) {
	for _, l := range []struct {
		name string
		inst config.ServerInstanceConfig
	}{{"HTTP", cfg.Server.HTTP}, {"gRPC", cfg.Server.GRPC}} {
		if !l.inst.Enabled || netutil.IsLoopbackHost(l.inst.BindHost()) {
			continue
		}
		report.warn(fmt.Sprintf("%s listener binds %s, reachable from the network: bind 127.0.0.1 behind a reverse proxy, or restrict the port with a firewall",
			l.name, l.inst.BindHost()))
	}
}

func warnAuditDurabilityStandard(cfg *config.Config, report *postureReport) {
	st := cfg.Storage.Database.EffectiveAuditDurability(cfg.Storage.Type)
	if st.Level == config.AuditDurabilityStandard {
		report.warn(fmt.Sprintf("%s is standard (or the deprecated insecure_audit_skip_durable_sync is true): an OS crash or power loss can lose the last audit rows; set %s: strict to wait for the disk sync",
			config.AuditDurabilitySettingName, config.AuditDurabilitySettingName))
	}
}

// warnRareAuditCheckpoints reports checkpoints that are on but scheduled so far
// apart that the chain goes unsigned and unverified for days. Switching them off
// is the registry entry audit_checkpoints.insecure_disable_audit_checkpoints.
func warnRareAuditCheckpoints(cfg *config.Config, report *postureReport) {
	if cfg.AuditCheckpoints.Disabled {
		return
	}
	if every := cfg.AuditCheckpoints.GetInterval(); every > warnMaxCheckpointInterval {
		report.warn(fmt.Sprintf("audit_checkpoints.schedule is %s, longer than %s: the audit chain is signed and re-verified only that often, so a database writer can rewrite it undetected in between; set it to 24h (the built-in default) or less",
			every, warnMaxCheckpointInterval))
	}
}

func warnSessionTTLs(cfg *config.Config, report *postureReport) {
	if access := cfg.Session.GetAccessTTL(); access > warnMaxAccessTTL {
		report.warn(fmt.Sprintf("session.access_ttl is %s, longer than %s: set it to 30m or 1h; clients refresh silently", access, warnMaxAccessTTL))
	}
	// An unset absolute_ttl is the 12h default (ADR-135 D1); an explicit "0" is
	// the registry entry session.insecure_disable_absolute_ceiling, reported as a
	// deviation with the other weakened settings, so it is not repeated here.
	if abs := cfg.Session.GetAbsoluteTTL(); abs > warnMaxAbsoluteTTL {
		report.warn(fmt.Sprintf("session.absolute_ttl is %s, longer than %s: set it to 12h or 24h", abs, warnMaxAbsoluteTTL))
	}
}
