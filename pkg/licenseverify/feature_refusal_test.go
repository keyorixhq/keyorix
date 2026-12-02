package licenseverify

import (
	"strings"
	"testing"
	"time"
)

// An active license that lacks the feature must say which feature is missing and what the
// license does grant, instead of the generic "requires a valid license (current state: active)".
func TestFeatureRefusal_ActiveLicenseWithoutFeatureNamesIt(t *testing.T) {
	tok, reg := signed(t, License{
		Licensee: "Acme", Plan: "community", Features: []string{"other_feature"},
		IssuedAt: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
	})
	st := Evaluate(tok, reg, "", time.Now(), 14*24*time.Hour)
	if st.State != StateActive {
		t.Fatalf("fixture: state %s, want active", st.State)
	}
	got := st.FeatureRefusal(FeatureAirgapUpdates)
	for _, want := range []string{FeatureAirgapUpdates, "does not grant", "other_feature", "active"} {
		if !strings.Contains(got, want) {
			t.Errorf("refusal %q does not contain %q", got, want)
		}
	}
	if strings.Contains(got, "requires a valid license") {
		t.Errorf("refusal %q blames the license validity; it is valid", got)
	}
}

func TestFeatureRefusal_ActiveLicenseWithNoFeaturesSaysSo(t *testing.T) {
	st := Status{State: StateActive}
	if got := st.FeatureRefusal(FeatureAirgapUpdates); !strings.Contains(got, "no features") {
		t.Errorf("refusal %q does not say the license grants no features", got)
	}
}

func TestFeatureRefusal_NotGrantingStatesKeepTheStateWording(t *testing.T) {
	for _, s := range []State{StateNone, StateInvalid, StateExpired} {
		got := Status{State: s}.FeatureRefusal(FeatureAirgapUpdates)
		want := "requires a valid license (current state: " + string(s) + ")"
		if got != want {
			t.Errorf("state %s: refusal %q, want %q", s, got, want)
		}
	}
}

func TestFeatureRefusal_GrantedFeatureIsEmpty(t *testing.T) {
	st := Status{State: StateActive, Features: []string{FeatureAirgapUpdates}}
	if got := st.FeatureRefusal(FeatureAirgapUpdates); got != "" {
		t.Errorf("granted feature gave refusal %q", got)
	}
}
