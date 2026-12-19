package licenseverify

import (
	"strings"
	"testing"
	"time"
)

// LICENSE-CLOCK-1 (T-12, F-12): the evaluation half of licence time and binding. These
// tests use only the API that exists on main, so they compile there and fail on the
// behaviour.

// TestEvaluate_GraceIsCapped: a grace window above 90 days is evaluated as 90 days, so a
// configured or flagged century of grace does not keep an expired licence granting.
func TestEvaluate_GraceIsCapped(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	century := 876000 * time.Hour
	for _, tc := range []struct {
		name         string
		expiredSince time.Duration
		want         State
	}{
		{"expired 100 days ago, century of grace", 100 * 24 * time.Hour, StateExpired},
		{"expired a year ago, century of grace", 365 * 24 * time.Hour, StateExpired},
		{"expired 89 days ago, century of grace", 89 * 24 * time.Hour, StateExpiringSoon},
	} {
		t.Run(tc.name, func(t *testing.T) {
			notAfter := now.Add(-tc.expiredSince)
			token, reg := signed(t, License{
				Licensee: "ACME", Features: []string{FeatureAirgapUpdates}, DeploymentID: "dep-1",
				IssuedAt: notAfter.Add(-365 * 24 * time.Hour), NotAfter: notAfter,
			})
			st := Evaluate(token, reg, "dep-1", now, century)
			if st.State != tc.want {
				t.Fatalf("state = %s, want %s (%s)", st.State, tc.want, st.Reason)
			}
			if tc.want == StateExpired && st.Grants() {
				t.Fatal("an expired licence past the grace cap must grant nothing")
			}
		})
	}
}

// TestEvaluate_ClockBeforeIssuedAtDegrades: a host clock more than a day before the
// licence's issued_at means the clock is wrong or was set back. The licence degrades to the
// baseline with a reason that says so; the server keeps running (never deny service).
func TestEvaluate_ClockBeforeIssuedAtDegrades(t *testing.T) {
	realNow := time.Unix(1_800_000_000, 0).UTC()
	for _, tc := range []struct {
		name     string
		issuedAt time.Time
		clock    time.Time
	}{
		{"issued_at five years ahead of the clock", realNow.Add(5 * 365 * 24 * time.Hour), realNow},
		{"clock set ten years before issued_at", realNow, realNow.Add(-10 * 365 * 24 * time.Hour)},
		{"clock 25 hours before issued_at", realNow, realNow.Add(-25 * time.Hour)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token, reg := signed(t, License{
				Licensee: "ACME", Features: []string{FeatureAirgapUpdates}, DeploymentID: "dep-1",
				IssuedAt: tc.issuedAt, NotAfter: tc.issuedAt.Add(365 * 24 * time.Hour),
			})
			st := Evaluate(token, reg, "dep-1", tc.clock, 14*24*time.Hour)
			if st.Grants() || st.HasFeature(FeatureAirgapUpdates) {
				t.Fatalf("a clock before issued_at must degrade to the baseline, got %s", st.State)
			}
			if st.State != StateInvalid {
				t.Fatalf("state = %s, want %s", st.State, StateInvalid)
			}
			if !strings.Contains(st.Reason, "clock") || !strings.Contains(st.Reason, "issued") {
				t.Fatalf("reason must name the clock and the issue date, got %q", st.Reason)
			}
		})
	}
}

// TestEvaluate_ClockSkewWithinADayIsTolerated: a host whose clock runs a few hours behind
// the issuing machine still activates a freshly issued licence.
func TestEvaluate_ClockSkewWithinADayIsTolerated(t *testing.T) {
	issued := time.Unix(1_800_000_000, 0).UTC()
	token, reg := signed(t, License{
		Licensee: "ACME", Features: []string{FeatureAirgapUpdates}, DeploymentID: "dep-1",
		IssuedAt: issued, NotAfter: issued.Add(365 * 24 * time.Hour),
	})
	for _, behind := range []time.Duration{0, time.Hour, 23 * time.Hour, 24 * time.Hour} {
		st := Evaluate(token, reg, "dep-1", issued.Add(-behind), 14*24*time.Hour)
		if st.State != StateActive {
			t.Fatalf("clock %s behind issued_at: state = %s, want active (%s)", behind, st.State, st.Reason)
		}
	}
}

// TestEvaluate_UnboundLicenceSaysWhatItDoes: a feature-granting licence without
// deployment_id still grants (no customers hold one, but tokens issued before the issuing
// policy existed may), and the status says that it works on any install.
func TestEvaluate_UnboundLicenceSaysWhatItDoes(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	token, reg := signed(t, License{
		Licensee: "ACME", Features: []string{FeatureAirgapUpdates},
		IssuedAt: now, NotAfter: now.Add(365 * 24 * time.Hour),
	})
	for _, dep := range []string{"", "dep-1", "dep-2"} {
		st := Evaluate(token, reg, dep, now, 14*24*time.Hour)
		if st.State != StateActive || !st.HasFeature(FeatureAirgapUpdates) {
			t.Fatalf("deployment %q: state = %s, want active and granting", dep, st.State)
		}
		if !strings.Contains(st.Reason, "not bound to a deployment") || !strings.Contains(st.Reason, "any install") {
			t.Fatalf("deployment %q: reason must say the licence is unbound and works on any install, got %q", dep, st.Reason)
		}
	}

	// Near expiry the renewal reason stays and the binding note is added to it.
	st := Evaluate(token, reg, "", now.Add(350*24*time.Hour), 14*24*time.Hour)
	if st.State != StateExpiringSoon || !strings.Contains(st.Reason, "renew soon") || !strings.Contains(st.Reason, "not bound to a deployment") {
		t.Fatalf("expiring unbound licence: state %s, reason %q", st.State, st.Reason)
	}

	// A bound licence, and an unbound one that grants nothing, carry no binding note.
	bound, breg := signed(t, License{
		Licensee: "ACME", Features: []string{FeatureAirgapUpdates}, DeploymentID: "dep-1",
		IssuedAt: now, NotAfter: now.Add(365 * 24 * time.Hour),
	})
	if st := Evaluate(bound, breg, "dep-1", now, 14*24*time.Hour); st.State != StateActive || st.Reason != "" {
		t.Fatalf("bound licence: state %s, reason %q, want active with no reason", st.State, st.Reason)
	}
	bare, rreg := signed(t, License{Licensee: "ACME", IssuedAt: now, NotAfter: now.Add(365 * 24 * time.Hour)})
	if st := Evaluate(bare, rreg, "", now, 14*24*time.Hour); st.State != StateActive || st.Reason != "" {
		t.Fatalf("featureless unbound licence: state %s, reason %q, want active with no reason", st.State, st.Reason)
	}
}
