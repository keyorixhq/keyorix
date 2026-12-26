package config

import (
	"strings"
	"testing"
	"time"
)

// TestEffectiveSchemaFloorCheckInterval: empty is the default, in-range
// durations pass through, anything else is refused (never silently replaced
// by the default, and never above the maximum).
func TestEffectiveSchemaFloorCheckInterval(t *testing.T) {
	for _, tc := range []struct {
		raw     string
		want    time.Duration
		wantErr string
	}{
		{"", DefaultSchemaFloorCheckInterval, ""},
		{"1s", time.Second, ""},
		{"30s", 30 * time.Second, ""},
		{"5m", 5 * time.Minute, ""},
		{"999ms", 0, "outside the allowed range"},
		{"5m1s", 0, "outside the allowed range"},
		{"24h", 0, "outside the allowed range"},
		{"0", 0, "outside the allowed range"},
		{"-10s", 0, "outside the allowed range"},
		{"ten seconds", 0, "is not a duration"},
	} {
		d := DatabaseConfig{SchemaFloorCheckInterval: tc.raw}
		got, err := d.EffectiveSchemaFloorCheckInterval()
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) || !strings.Contains(err.Error(), SchemaFloorCheckIntervalSettingName) {
				t.Errorf("%q: err = %v, want one containing %q and the setting name", tc.raw, err, tc.wantErr)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("%q: got %s, %v; want %s", tc.raw, got, err, tc.want)
		}
	}
}

// TestValidate_RefusesOutOfRangeSchemaFloorCheckInterval: the bound is
// enforced at start, through Validate, not only by the getter.
func TestValidate_RefusesOutOfRangeSchemaFloorCheckInterval(t *testing.T) {
	c := &Config{}
	c.Storage.Database.SchemaFloorCheckInterval = "1h"
	if err := validateStorageSection(c); err == nil || !strings.Contains(err.Error(), SchemaFloorCheckIntervalSettingName) {
		t.Fatalf("validateStorageSection = %v, want a refusal naming %s", err, SchemaFloorCheckIntervalSettingName)
	}
}
