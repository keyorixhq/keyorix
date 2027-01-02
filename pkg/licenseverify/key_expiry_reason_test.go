package licenseverify

import (
	"strings"
	"testing"
	"time"
)

// LICENSE-KEYMARK-1: a licence-signing key refused because it had expired by the time the
// licence is judged at (the clock mark or the time floor, not the set-back host clock) must say
// which time that was and why, with the same WARNING the licence's own dates carry. Without it
// the operator sees a key that "expired" although the host clock says it is in date, and no
// pointer to the clock or to license-clock-reset.

// TestEvaluateWithClock_KeyExpiryReasonNamesMark: the refusal of a key expired at the mark names
// the host clock, the mark and license-clock-reset; at the floor it names the floor; with no
// mark and no floor (the clock alone) it carries no WARNING, exactly as before.
func TestEvaluateWithClock_KeyExpiryReasonNamesMark(t *testing.T) {
	now := time.Now().UTC()
	lastDay := now.Add(10 * 24 * time.Hour)
	mark := now.Add(60 * 24 * time.Hour)
	lic := License{Licensee: "ACME", Features: []string{FeatureAirgapUpdates},
		IssuedAt: now.Add(-30 * 24 * time.Hour), NotAfter: now.Add(365 * 24 * time.Hour)}
	token, reg := datedLicence(t, lic, lastDay)

	for _, tc := range []struct {
		name  string
		clock Clock
		want  []string // substrings of the reason
		none  []string // substrings the reason must not carry
	}{
		{
			name:  "mark",
			clock: Clock{Now: now, Mark: mark},
			want: []string{"past its validity end", "WARNING: this host's clock (" + now.Format(time.RFC3339) + ")",
				"latest time this deployment has recorded (" + mark.Format(time.RFC3339) + ")",
				"judged at " + mark.Add(-ClockMarkSkew).Format(time.RFC3339), "license-clock-reset"},
		},
		{
			name:  "mark with an older floor",
			clock: Clock{Now: now, Mark: mark, Floor: now.Add(-24 * time.Hour), FloorSource: "the build date of this binary"},
			want:  []string{"past its validity end", "latest time this deployment has recorded (" + mark.Format(time.RFC3339) + ")"},
			none:  []string{"the build date of this binary"},
		},
		{
			name:  "floor",
			clock: Clock{Now: now, Floor: mark, FloorSource: "the build date of this binary"},
			want:  []string{"past its validity end", "is earlier than the build date of this binary (" + mark.Format(time.RFC3339) + ")"},
			none:  []string{"license-clock-reset"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := EvaluateWithClock(token, reg, "", DefaultGrace, tc.clock)
			if st.State != StateInvalid {
				t.Fatalf("state = %s (%s), want %s", st.State, st.Reason, StateInvalid)
			}
			for _, w := range tc.want {
				if !strings.Contains(st.Reason, w) {
					t.Errorf("reason lacks %q:\n%s", w, st.Reason)
				}
			}
			for _, n := range tc.none {
				if strings.Contains(st.Reason, n) {
					t.Errorf("reason carries %q:\n%s", n, st.Reason)
				}
			}
		})
	}
}

// TestEvaluateWithClock_KeyReasonUnchangedWithoutMark: a zero mark and floor, a mark the clock
// is within a day of, and a healthy host (key in date at clock and mark) behave as before: no
// WARNING on a refusal by the clock alone, and an in-date key grants.
func TestEvaluateWithClock_KeyReasonUnchangedWithoutMark(t *testing.T) {
	now := time.Now().UTC()
	lic := License{Licensee: "ACME", Features: []string{FeatureAirgapUpdates},
		IssuedAt: now.Add(-30 * 24 * time.Hour), NotAfter: now.Add(365 * 24 * time.Hour)}

	expired, expReg := datedLicence(t, lic, now.Add(-2*24*time.Hour))
	for _, c := range []Clock{{Now: now}, {Now: now, Mark: now.Add(12 * time.Hour)}} {
		st := EvaluateWithClock(expired, expReg, "", DefaultGrace, c)
		if st.State != StateInvalid || !strings.Contains(st.Reason, "past its validity end") {
			t.Fatalf("clock %+v: key expired by the clock: state = %s (%s), want invalid", c, st.State, st.Reason)
		}
		if strings.Contains(st.Reason, "WARNING") {
			t.Fatalf("clock %+v: the clock was used, the reason must carry no WARNING: %q", c, st.Reason)
		}
	}

	healthy, okReg := datedLicence(t, lic, now.Add(200*24*time.Hour))
	for _, c := range []Clock{{Now: now}, {Now: now, Mark: now.Add(12 * time.Hour)}, {Now: now, Mark: now.Add(60 * 24 * time.Hour)}} {
		if st := EvaluateWithClock(healthy, okReg, "", DefaultGrace, c); !st.Grants() {
			t.Fatalf("clock %+v: key in date at clock and mark: state = %s (%s), want granting", c, st.State, st.Reason)
		}
	}
}

// TestGate_KeyExpiredAtMarkRefusedAndNamed: the server's path (Gate with SetClockMark) refuses
// every feature for a licence whose signing key expired by the mark, however far the host clock
// is set back, and its reason names the mark.
func TestGate_KeyExpiredAtMarkRefusedAndNamed(t *testing.T) {
	now := time.Now().UTC()
	mark := now.Add(60 * 24 * time.Hour)
	lic := License{Licensee: "ACME", Features: []string{FeatureAirgapUpdates},
		IssuedAt: now.Add(-30 * 24 * time.Hour), NotAfter: now.Add(365 * 24 * time.Hour)}
	token, reg := datedLicence(t, lic, now.Add(10*24*time.Hour))

	g := NewGate(token, reg, "", DefaultGrace)
	if !g.HasFeature(FeatureAirgapUpdates) {
		t.Fatalf("premise: with no mark the key is in date, got %+v", g.Status())
	}
	g.SetClockMark(func() time.Time { return mark })
	st := g.Status()
	if g.HasFeature(FeatureAirgapUpdates) || st.State != StateInvalid {
		t.Fatalf("key expired by the mark: state = %s (%s), want %s and no feature", st.State, st.Reason, StateInvalid)
	}
	if !strings.Contains(st.Reason, "latest time this deployment has recorded ("+mark.Format(time.RFC3339)+")") {
		t.Fatalf("reason must name the mark: %q", st.Reason)
	}
}
