package main

import "testing"

// TestLiveEnvNeverResolvesTheTOTPSeedAsAPlaceholder: the seed is read only by
// the TOTP branches, so a scenario cannot place it in a request.
func TestLiveEnvNeverResolvesTheTOTPSeedAsAPlaceholder(t *testing.T) {
	t.Setenv("LEARNER_ZAP_TOTPSECRET_USER_A", "JBSWY3DPEHPK3PXPSEEDVALUE")
	t.Setenv("LEARNER_ZAP_TOKEN_OPS", "tok")
	for _, kind := range []string{"TOTPSECRET", "SOMETHINGELSE"} {
		if v, err := (liveEnv{}).Secret(kind, "user-a", 0); err == nil || v != "" {
			t.Errorf("Secret(%q) = %q, %v, want an error and no value", kind, v, err)
		}
	}
	if v, err := (liveEnv{}).Secret("TOKEN", "ops", 0); err != nil || v != "tok" {
		t.Errorf("Secret(TOKEN) = %q, %v, want tok", v, err)
	}
}

func TestCleartextWarning(t *testing.T) {
	for _, c := range []struct {
		base string
		warn bool
	}{
		{"http://127.0.0.1:8080", false},
		{"http://localhost:8080", false},
		{"http://[::1]:8080", false},
		{"https://keyorix.example.com", false},
		{"http://keyorix.example.com", true},
		{"http://10.0.0.5:8080", true},
	} {
		if got := cleartextWarning(c.base) != ""; got != c.warn {
			t.Errorf("cleartextWarning(%q) warns = %v, want %v", c.base, got, c.warn)
		}
	}
}
