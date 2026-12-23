package licenseverify

import (
	"strings"
	"testing"
	"time"
)

// LICENCE-CLOCK-HWM-1 (#5820): a host clock set back to any time after issued_at made an
// expired licence valid again. The server now passes its recorded clock high-water mark,
// and a clock more than a day behind it degrades the licence like a clock before issued_at.

// TestEvaluateWithClockMark_ClockSetBackAfterMarkDegrades: a licence that expired (grace
// spent) is revived by Evaluate when the clock is set back inside its validity window; with
// the recorded mark the same clock reading degrades to the baseline with its own reason.
func TestEvaluateWithClockMark_ClockSetBackAfterMarkDegrades(t *testing.T) {
	issued := time.Unix(1_800_000_000, 0).UTC()
	notAfter := issued.Add(365 * 24 * time.Hour)
	grace := 14 * 24 * time.Hour
	token, reg := signed(t, License{
		Licensee: "ACME", Features: []string{FeatureAirgapUpdates}, DeploymentID: "dep-1",
		IssuedAt: issued, NotAfter: notAfter,
	})
	mark := notAfter.Add(60 * 24 * time.Hour) // the server has seen a time past the grace
	for _, tc := range []struct {
		name  string
		clock time.Time
	}{
		{"set back to mid-validity", issued.Add(180 * 24 * time.Hour)},
		{"set back to just after issued_at", issued.Add(time.Hour)},
		{"set back 25 hours", mark.Add(-25 * time.Hour)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.clock.Before(notAfter) {
				if st := Evaluate(token, reg, "dep-1", tc.clock, grace); !st.Grants() {
					t.Fatalf("premise: without a mark the set-back clock revives the licence, got %s", st.State)
				}
			}
			st := EvaluateWithClockMark(token, reg, "dep-1", tc.clock, grace, mark)
			if st.Grants() || st.HasFeature(FeatureAirgapUpdates) {
				t.Fatalf("a clock more than a day behind the mark must degrade, got %s", st.State)
			}
			if st.State != StateInvalid {
				t.Fatalf("state = %s, want %s", st.State, StateInvalid)
			}
			for _, want := range []string{"set back", "latest time this deployment has recorded", mark.Format(time.RFC3339), "license-clock-reset"} {
				if !strings.Contains(st.Reason, want) {
					t.Fatalf("reason must contain %q, got %q", want, st.Reason)
				}
			}
			if st.Licensee != "ACME" || !st.NotAfter.Equal(notAfter) {
				t.Fatalf("a degraded status still names the licence, got %+v", st)
			}
		})
	}
}

// TestEvaluateWithClockMark_InDateLicenceAlsoDegrades: the rule does not depend on expiry: a
// clock set back more than a day behind the mark is untrusted even for a licence in date.
func TestEvaluateWithClockMark_InDateLicenceAlsoDegrades(t *testing.T) {
	issued := time.Unix(1_800_000_000, 0).UTC()
	token, reg := signed(t, License{
		Licensee: "ACME", Features: []string{FeatureAirgapUpdates}, DeploymentID: "dep-1",
		IssuedAt: issued, NotAfter: issued.Add(365 * 24 * time.Hour),
	})
	mark := issued.Add(100 * 24 * time.Hour)
	if st := EvaluateWithClockMark(token, reg, "dep-1", mark.Add(-48*time.Hour), 0, mark); st.State != StateInvalid {
		t.Fatalf("state = %s, want invalid", st.State)
	}
}

// TestEvaluateWithClockMark_SkewWithinADayIsTolerated: replicas whose clocks disagree by up
// to a day, or a clock exactly a day behind the mark, keep the licence granting; a clock
// ahead of the mark is never a problem.
func TestEvaluateWithClockMark_SkewWithinADayIsTolerated(t *testing.T) {
	issued := time.Unix(1_800_000_000, 0).UTC()
	token, reg := signed(t, License{
		Licensee: "ACME", Features: []string{FeatureAirgapUpdates}, DeploymentID: "dep-1",
		IssuedAt: issued, NotAfter: issued.Add(365 * 24 * time.Hour),
	})
	mark := issued.Add(30 * 24 * time.Hour)
	for _, off := range []time.Duration{-24 * time.Hour, -23 * time.Hour, -time.Hour, 0, time.Hour, 100 * 24 * time.Hour} {
		st := EvaluateWithClockMark(token, reg, "dep-1", mark.Add(off), 14*24*time.Hour, mark)
		if !st.Grants() {
			t.Fatalf("clock %s from the mark: state = %s, want granting (%s)", off, st.State, st.Reason)
		}
	}
}

// TestEvaluateWithClockMark_ZeroMarkIsEvaluate: with no mark recorded the verdict is
// Evaluate's, for every state (the CLI and a server whose storage could not be read).
func TestEvaluateWithClockMark_ZeroMarkIsEvaluate(t *testing.T) {
	issued := time.Unix(1_800_000_000, 0).UTC()
	token, reg := signed(t, License{
		Licensee: "ACME", Features: []string{FeatureAirgapUpdates}, DeploymentID: "dep-1",
		IssuedAt: issued, NotAfter: issued.Add(365 * 24 * time.Hour),
	})
	for _, clock := range []time.Time{issued.Add(-48 * time.Hour), issued, issued.Add(360 * 24 * time.Hour), issued.Add(370 * 24 * time.Hour), issued.Add(500 * 24 * time.Hour)} {
		for _, tok := range []string{token, "", "garbage"} {
			a := Evaluate(tok, reg, "dep-1", clock, 14*24*time.Hour)
			b := EvaluateWithClockMark(tok, reg, "dep-1", clock, 14*24*time.Hour, time.Time{})
			if a.State != b.State || a.Reason != b.Reason {
				t.Fatalf("clock %s: Evaluate %s %q, zero mark %s %q", clock, a.State, a.Reason, b.State, b.Reason)
			}
		}
	}
}

// TestEvaluateWithClockMark_NoLicenceUnaffected: the mark changes only what a validly signed
// licence grants; no licence stays "none" and a forged one stays a signature failure.
func TestEvaluateWithClockMark_NoLicenceUnaffected(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	mark := now.Add(365 * 24 * time.Hour)
	if st := EvaluateWithClockMark("", nil, "", now, 0, mark); st.State != StateNone {
		t.Fatalf("no token: state = %s, want none", st.State)
	}
	token, _ := signed(t, License{Licensee: "ACME", IssuedAt: now, NotAfter: now.Add(time.Hour)})
	_, otherReg := signed(t, License{Licensee: "Other", IssuedAt: now, NotAfter: now.Add(time.Hour)})
	if st := EvaluateWithClockMark(token, otherReg, "", now, 0, mark); st.State != StateInvalid || !strings.HasPrefix(st.Reason, "signature:") {
		t.Fatalf("forged token: state %s reason %q, want the signature failure", st.State, st.Reason)
	}
}

// TestGate_SetClockMark: the gate evaluates with the mark its source returns on every call
// (the server's in-memory keeper), and without a source it is Evaluate.
func TestGate_SetClockMark(t *testing.T) {
	issued := time.Unix(1_800_000_000, 0).UTC()
	token, reg := signed(t, License{
		Licensee: "ACME", Features: []string{FeatureBilling}, DeploymentID: "dep-1",
		IssuedAt: issued, NotAfter: issued.Add(365 * 24 * time.Hour),
	})
	clock := issued.Add(10 * 24 * time.Hour)
	g := NewGate(token, reg, "dep-1", 0)
	g.now = func() time.Time { return clock }
	if !g.HasFeature(FeatureBilling) {
		t.Fatalf("no mark source: want granting, got %s", g.Status().State)
	}
	var mark time.Time
	g.SetClockMark(func() time.Time { return mark })
	if !g.HasFeature(FeatureBilling) {
		t.Fatal("a zero mark must not degrade")
	}
	mark = clock.Add(48 * time.Hour)
	if g.HasFeature(FeatureBilling) || g.Status().State != StateInvalid {
		t.Fatalf("clock two days behind the mark: want invalid, got %s", g.Status().State)
	}
	mark = clock.Add(12 * time.Hour)
	if !g.HasFeature(FeatureBilling) {
		t.Fatal("the gate must re-read the mark on every call")
	}
}
