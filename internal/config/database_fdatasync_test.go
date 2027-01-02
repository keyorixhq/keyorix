package config

import (
	"testing"

	yaml "go.yaml.in/yaml/v4"
)

// TestEffectiveFdatasync_DefaultOnExplicitFalseWins pins the storage.database.fdatasync
// default (ADR-112 amendment 2026-12-31): an absent key is on, an explicit false
// is off, and only a present key counts as the operator's choice.
func TestEffectiveFdatasync_DefaultOnExplicitFalseWins(t *testing.T) {
	for _, tc := range []struct {
		name, yaml          string
		effective, explicit bool
	}{
		{"absent", "path: x.db\n", true, false},
		{"explicit_false", "fdatasync: false\n", false, true},
		{"explicit_true", "fdatasync: true\n", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var d DatabaseConfig
			if err := yaml.Unmarshal([]byte(tc.yaml), &d); err != nil {
				t.Fatal(err)
			}
			if got := d.EffectiveFdatasync(); got != tc.effective {
				t.Errorf("EffectiveFdatasync() = %v, want %v", got, tc.effective)
			}
			if got := d.FdatasyncExplicit(); got != tc.explicit {
				t.Errorf("FdatasyncExplicit() = %v, want %v", got, tc.explicit)
			}
		})
	}
	var zero DatabaseConfig
	if !zero.EffectiveFdatasync() {
		t.Error("a DatabaseConfig built in code without the key must get the default (true)")
	}
}
