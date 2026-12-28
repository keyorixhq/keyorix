package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// REDTEAM D-6 (DATA F17): encryption off needs the explicit opt-out to start.
func TestCheckAtRestOptOut_States(t *testing.T) {
	cases := []struct {
		name    string
		enc     EncryptionConfig
		refused bool
	}{
		{"encryption on", EncryptionConfig{Enabled: true}, false},
		{"encryption on, leftover opt-out", EncryptionConfig{Enabled: true, InsecureDisableEncryptionAtRest: true}, false},
		{"encryption off, no opt-out", EncryptionConfig{}, true},
		{"encryption off, opt-out", EncryptionConfig{InsecureDisableEncryptionAtRest: true}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.enc.CheckAtRestOptOut()
			if !tc.refused {
				if err != nil {
					t.Fatalf("want nil, got %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("encryption off without the opt-out was not refused")
			}
			msg := err.Error()
			for _, want := range []string{
				EncryptionAtRestOptOutKey + ": true",
				"secret values", "admin DSNs", "lease credentials", "notification channel URLs", "in clear",
				"storage.encryption.enabled: true",
			} {
				if !strings.Contains(msg, want) {
					t.Errorf("refusal does not say %q: %s", want, msg)
				}
			}
		})
	}
}

// The opt-out is a real key the strict loader accepts, and setting it does not
// take the registry entry out of effect: the deviation is still reported.
func TestEncryptionAtRestOptOut_LoadsAndStaysInRegistry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "keyorix.yaml")
	body := "storage:\n  type: local\n  database:\n    path: keyorix.db\n  encryption:\n    enabled: false\n    insecure_disable_encryption_at_rest: true\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !cfg.Storage.Encryption.InsecureDisableEncryptionAtRest {
		t.Fatal("insecure_disable_encryption_at_rest: true did not load")
	}
	if err := cfg.Storage.Encryption.CheckAtRestOptOut(); err != nil {
		t.Fatalf("opt-out set but refused: %v", err)
	}
	var found bool
	for _, s := range InsecureSettingsRegistry {
		if s.Name != EncryptionAtRestOptOutKey {
			continue
		}
		found = true
		if !s.InEffect(cfg) || s.Value(cfg) != "true" {
			t.Fatalf("registry entry not in effect with encryption off and the opt-out set (value %q)", s.Value(cfg))
		}
		cfg.Storage.Encryption.Enabled = true
		if s.InEffect(cfg) {
			t.Fatal("registry entry in effect with encryption on (a leftover opt-out is moot)")
		}
	}
	if !found {
		t.Fatalf("no registry entry %s", EncryptionAtRestOptOutKey)
	}
}
