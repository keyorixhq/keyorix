// audit_sync_interval_test.go — storage.database.audit_sync_interval (ADR-112
// Amendment 8, Decision 1): the bound on SQLite standard's loss window.
package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestAuditSyncInterval_DefaultAndExplicitOnSQLiteStandard: on SQLite at
// standard the interval defaults to 500ms and an explicit value in range is
// what EffectiveAuditDurability, the start-up line and the settings diff see.
func TestAuditSyncInterval_DefaultAndExplicitOnSQLiteStandard(t *testing.T) {
	for _, storageType := range []string{"local", "sqlite"} {
		for _, tc := range []struct {
			lines []string
			want  time.Duration
		}{
			{[]string{"audit_durability: standard"}, 500 * time.Millisecond},
			{[]string{"insecure_audit_skip_durable_sync: true"}, 500 * time.Millisecond},
			{[]string{"audit_durability: standard", "audit_sync_interval: 200ms"}, 200 * time.Millisecond},
			{[]string{"audit_durability: standard", "audit_sync_interval: 10ms"}, 10 * time.Millisecond},
			{[]string{"audit_durability: standard", "audit_sync_interval: 5s"}, 5 * time.Second},
		} {
			cfg, err := loadAndValidate(t, writeAuditDurabilityConfig(t, storageType, tc.lines...))
			require.NoError(t, err, "%s %v", storageType, tc.lines)
			st := cfg.Storage.Database.EffectiveAuditDurability(cfg.Storage.Type)
			require.Equal(t, tc.want, st.SyncInterval, "%s %v", storageType, tc.lines)
			require.Contains(t, st.StartupLine(), "audit_sync_interval ("+tc.want.String()+")")
			require.Equal(t, tc.want.String(), trackedSettingValue(t, cfg, AuditSyncIntervalSettingName))
		}
	}
}

// TestAuditSyncInterval_RejectedWhereItDoesNotApply: the setting refuses to
// start on PostgreSQL (its window is the WAL writer's) and on SQLite strict
// (nothing is relaxed, so nothing is synced), rather than being silently
// ignored. Where it does not apply the interval is zero and the settings diff
// records "false".
func TestAuditSyncInterval_RejectedWhereItDoesNotApply(t *testing.T) {
	for _, tc := range []struct {
		storageType string
		lines       []string
	}{
		{"postgres", nil},
		{"postgresql", []string{"audit_durability: standard"}},
		{"postgres", []string{"audit_durability: strict"}},
		{"local", nil},
		{"sqlite", []string{"audit_durability: strict"}},
		{"local", []string{"insecure_audit_skip_durable_sync: false"}},
	} {
		lines := append([]string{"audit_sync_interval: 500ms"}, tc.lines...)
		_, err := loadAndValidate(t, writeAuditDurabilityConfig(t, tc.storageType, lines...))
		require.Error(t, err, "%s %v", tc.storageType, lines)
		require.Contains(t, err.Error(), "audit_sync_interval applies only to storage.type local/sqlite with audit_durability: standard")

		cfg, err := loadAndValidate(t, writeAuditDurabilityConfig(t, tc.storageType, tc.lines...))
		require.NoError(t, err)
		require.Zero(t, cfg.Storage.Database.EffectiveAuditDurability(cfg.Storage.Type).SyncInterval)
		require.Equal(t, "false", trackedSettingValue(t, cfg, AuditSyncIntervalSettingName))
	}
}

// TestAuditSyncInterval_RejectsBadValues: not a duration, zero, negative, and
// out of the 10ms..5s range all refuse to start on SQLite standard.
func TestAuditSyncInterval_RejectsBadValues(t *testing.T) {
	for _, v := range []string{"fast", "500", "0s", "-1s", "9ms", "5001ms", "1m"} {
		_, err := loadAndValidate(t, writeAuditDurabilityConfig(t, "local", "audit_durability: standard", "audit_sync_interval: "+v))
		require.Error(t, err, "audit_sync_interval: %s", v)
		require.Contains(t, err.Error(), AuditSyncIntervalSettingName)
	}
}

func trackedSettingValue(t *testing.T, cfg *Config, name string) string {
	t.Helper()
	for _, s := range TrackedSettings {
		if s.Name == name {
			return s.Value(cfg)
		}
	}
	t.Fatalf("%s is not a TrackedSetting", name)
	return ""
}
