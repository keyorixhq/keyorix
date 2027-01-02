package config

import (
	"strings"
	"testing"
	"time"
)

// TestEffectiveSQLiteIntegrityCheckInterval: empty is weekly, "0" is off,
// durations of at least the minimum pass through, anything else is refused
// (never silently replaced by the default).
func TestEffectiveSQLiteIntegrityCheckInterval(t *testing.T) {
	for _, tc := range []struct {
		raw     string
		want    time.Duration
		wantErr string
	}{
		{"", 7 * 24 * time.Hour, ""},
		{"0", 0, ""},
		{"0s", 0, ""},
		{"1h", time.Hour, ""},
		{"24h", 24 * time.Hour, ""},
		{"8760h", 8760 * time.Hour, ""},
		{"59m", 0, "below the minimum"},
		{"1m", 0, "below the minimum"},
		{"-168h", 0, "below the minimum"},
		{"weekly", 0, "is not a duration"},
	} {
		d := DatabaseConfig{IntegrityCheckInterval: tc.raw}
		got, err := d.EffectiveSQLiteIntegrityCheckInterval()
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) || !strings.Contains(err.Error(), SQLiteIntegrityCheckIntervalSettingName) {
				t.Errorf("%q: err = %v, want one containing %q and the setting name", tc.raw, err, tc.wantErr)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("%q: got %s, %v; want %s", tc.raw, got, err, tc.want)
		}
	}
}

// TestValidate_RefusesBadSQLiteIntegrityCheckInterval: the minimum is enforced
// at start, through Validate, not only by the getter.
func TestValidate_RefusesBadSQLiteIntegrityCheckInterval(t *testing.T) {
	c := &Config{}
	c.Storage.Database.IntegrityCheckInterval = "5m"
	if err := validateStorageSection(c); err == nil || !strings.Contains(err.Error(), SQLiteIntegrityCheckIntervalSettingName) {
		t.Fatalf("validateStorageSection = %v, want a refusal naming %s", err, SQLiteIntegrityCheckIntervalSettingName)
	}
}
