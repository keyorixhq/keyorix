package licenseverify

import (
	"strings"
	"sync"
	"testing"
	"time"
)

// LICENSE-HARDEN-1 (FABLE-INFOSEC-LICENSE-1 F3, SUPPLY-1 F5): the clock high-water mark lives
// in the database, so a restored backup or a deleted row plus a clock set back revived an
// expired licence on the server (probe E-RESTORE-1), and the CLI had no mark at all. The time
// floor is compiled into the binary: a clock earlier than it is judged at it.

// TestEvaluateWithClock_FloorNeverRevivesExpired is E-RESTORE-1 with the mark gone (row
// deleted, or the CLI, which has none): a licence that expired before the floor stays expired
// however far the clock is set back, and the reason names the clock and the floor.
func TestEvaluateWithClock_FloorNeverRevivesExpired(t *testing.T) {
	issued := time.Unix(1_800_000_000, 0).UTC()
	notAfter := issued.Add(365 * 24 * time.Hour)
	grace := DefaultGrace
	token, reg := signed(t, License{Licensee: "ACME", Features: []string{FeatureAirgapUpdates}, IssuedAt: issued, NotAfter: notAfter})
	floor := notAfter.Add(30 * 24 * time.Hour) // built after the licence lapsed and its grace ran out
	for _, clock := range []time.Time{issued.Add(time.Hour), issued.Add(180 * 24 * time.Hour), notAfter.Add(-time.Hour)} {
		if st := EvaluateWithClockMark(token, reg, "", clock, grace, time.Time{}); !st.Grants() {
			t.Fatalf("premise: without a floor the set-back clock %s revives the licence, got %s", clock, st.State)
		}
		st := EvaluateWithClock(token, reg, "", grace, Clock{Now: clock, Floor: floor, FloorSource: "the build date of this binary"})
		if st.Grants() || st.State != StateExpired {
			t.Fatalf("clock %s before the floor: state = %s, want %s", clock, st.State, StateExpired)
		}
		for _, want := range []string{"license expired on", "WARNING", "set back", "the build date of this binary", clock.Format(time.RFC3339), floor.Format(time.RFC3339)} {
			if !strings.Contains(st.Reason, want) {
				t.Fatalf("reason must contain %q, got %q", want, st.Reason)
			}
		}
	}
}

// TestEvaluateWithClock_FloorKeepsInDateLicence: a clock behind the floor never takes away a
// licence that is in date at the floor (a dead RTC battery must not close a valid licence).
func TestEvaluateWithClock_FloorKeepsInDateLicence(t *testing.T) {
	issued := time.Unix(1_800_000_000, 0).UTC()
	notAfter := issued.Add(365 * 24 * time.Hour)
	token, reg := signed(t, License{Licensee: "ACME", Features: []string{FeatureAirgapUpdates}, IssuedAt: issued, NotAfter: notAfter})
	floor := issued.Add(100 * 24 * time.Hour)
	// Even a clock before issued_at (dead battery) is judged at the floor, not refused.
	for _, clock := range []time.Time{time.Unix(0, 0).UTC(), issued.Add(-48 * time.Hour), floor.Add(-time.Hour)} {
		st := EvaluateWithClock(token, reg, "", DefaultGrace, Clock{Now: clock, Floor: floor})
		if st.State != StateActive || !st.HasFeature(FeatureAirgapUpdates) {
			t.Fatalf("clock %s: state = %s (%s), want active", clock, st.State, st.Reason)
		}
		if !strings.Contains(st.Reason, "WARNING") || !strings.Contains(st.Reason, "the time floor") {
			t.Fatalf("clock %s: a clock below the floor must be named, got %q", clock, st.Reason)
		}
	}
}

// TestEvaluateWithClock_ClockAtOrAfterFloorIsUnchanged: a clock at or after the floor gives
// exactly EvaluateWithClockMark's verdict, reason included, with and without a mark.
func TestEvaluateWithClock_ClockAtOrAfterFloorIsUnchanged(t *testing.T) {
	issued := time.Unix(1_800_000_000, 0).UTC()
	notAfter := issued.Add(365 * 24 * time.Hour)
	token, reg := signed(t, License{Licensee: "ACME", Features: []string{FeatureAirgapUpdates}, IssuedAt: issued, NotAfter: notAfter})
	floor := issued.Add(10 * 24 * time.Hour)
	for _, clock := range []time.Time{floor, floor.Add(time.Hour), notAfter.Add(time.Hour), notAfter.Add(30 * 24 * time.Hour)} {
		for _, mark := range []time.Time{{}, clock.Add(48 * time.Hour)} {
			want := EvaluateWithClockMark(token, reg, "", clock, DefaultGrace, mark)
			got := EvaluateWithClock(token, reg, "", DefaultGrace, Clock{Now: clock, Mark: mark, Floor: floor})
			if got.State != want.State || got.Reason != want.Reason {
				t.Fatalf("clock %s mark %s: got %s %q, want %s %q", clock, mark, got.State, got.Reason, want.State, want.Reason)
			}
		}
	}
}

// TestEvaluateWithClock_LaterOfMarkAndFloorWins: with both bounds the licence is judged at the
// later one, and the WARNING names that one.
func TestEvaluateWithClock_LaterOfMarkAndFloorWins(t *testing.T) {
	issued := time.Unix(1_800_000_000, 0).UTC()
	notAfter := issued.Add(365 * 24 * time.Hour)
	token, reg := signed(t, License{Licensee: "ACME", Features: []string{FeatureAirgapUpdates}, IssuedAt: issued, NotAfter: notAfter})
	clock := issued.Add(time.Hour)
	// The floor is past the grace, the mark is not: the floor decides.
	st := EvaluateWithClock(token, reg, "", DefaultGrace, Clock{Now: clock, Mark: notAfter, Floor: notAfter.Add(60 * 24 * time.Hour), FloorSource: "the build date of this binary"})
	if st.State != StateExpired || !strings.Contains(st.Reason, "the build date of this binary") {
		t.Fatalf("floor later than mark: got %s %q", st.State, st.Reason)
	}
	// The mark is past the grace, the floor is not: the mark decides.
	st = EvaluateWithClock(token, reg, "", DefaultGrace, Clock{Now: clock, Mark: notAfter.Add(60 * 24 * time.Hour), Floor: issued.Add(48 * time.Hour)})
	if st.State != StateExpired || !strings.Contains(st.Reason, "latest time this deployment has recorded") {
		t.Fatalf("mark later than floor: got %s %q", st.State, st.Reason)
	}
}

// TestBuildTimeFloor: the injected build date wins, then the toolchain's vcs.time, then
// MinTimeFloor; nothing is ever below MinTimeFloor. A test binary carries neither, so
// BuildTimeFloor("unknown") is MinTimeFloor (a build without a build time has a defined floor).
func TestBuildTimeFloor(t *testing.T) {
	later := MinTimeFloor.Add(90 * 24 * time.Hour)
	for _, tc := range []struct {
		name, build, vcs string
		want             time.Time
	}{
		{"injected build date", later.Format(time.RFC3339), "", later},
		{"build date wins over vcs.time", later.Format(time.RFC3339), later.Add(time.Hour).Format(time.RFC3339), later},
		{"vcs.time when build date unknown", "unknown", later.Format(time.RFC3339), later},
		{"vcs.time when build date empty", "", later.Format(time.RFC3339), later},
		{"neither", "unknown", "", MinTimeFloor},
		{"garbage", "yesterday", "soon", MinTimeFloor},
		{"build date before MinTimeFloor", "2020-01-01T00:00:00Z", "", MinTimeFloor},
		{"non-UTC build date is normalised", "2027-03-01T12:00:00+02:00", "", time.Date(2027, 3, 1, 10, 0, 0, 0, time.UTC)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := buildTimeFloor(tc.build, tc.vcs); !got.Equal(tc.want) || got.Location() != time.UTC {
				t.Fatalf("buildTimeFloor(%q, %q) = %s, want %s UTC", tc.build, tc.vcs, got, tc.want)
			}
		})
	}
	if got := BuildTimeFloor("unknown"); !got.Equal(MinTimeFloor) {
		t.Fatalf("BuildTimeFloor in a test binary = %s, want MinTimeFloor %s", got, MinTimeFloor)
	}
}

// TestGraceFromHours: one conversion for server and CLI (F5): default 14 days, capped at
// MaxGrace.
func TestGraceFromHours(t *testing.T) {
	for _, tc := range []struct {
		hours int
		want  time.Duration
	}{{0, DefaultGrace}, {-5, DefaultGrace}, {1, time.Hour}, {720, 30 * 24 * time.Hour}, {MaxGraceHours, MaxGrace}, {MaxGraceHours + 1, MaxGrace}, {1 << 40, MaxGrace}} {
		if got := GraceFromHours(tc.hours); got != tc.want {
			t.Fatalf("GraceFromHours(%d) = %s, want %s", tc.hours, got, tc.want)
		}
	}
	if NewGate("", nil, "", 0).grace != DefaultGrace {
		t.Fatal("NewGate's default grace must be DefaultGrace")
	}
}

// TestGate_TimeFloor: a gate with a floor judges at it.
func TestGate_TimeFloor(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	token, reg := signed(t, License{Licensee: "ACME", Features: []string{FeatureAirgapUpdates}, IssuedAt: now.Add(-time.Hour), NotAfter: now.Add(100 * 24 * time.Hour)})
	g := NewGate(token, reg, "", 0)
	g.now = func() time.Time { return now }
	if !g.HasFeature(FeatureAirgapUpdates) {
		t.Fatalf("premise: in date, got %+v", g.Status())
	}
	g.SetTimeFloor(now.Add(200*24*time.Hour), "the build date of this binary")
	if st := g.Status(); st.State != StateExpired || !strings.Contains(st.Reason, "the build date of this binary") {
		t.Fatalf("gate with a floor past the grace: got %s %q", st.State, st.Reason)
	}
}

// TestGate_SetTokenSwapsUnderLoad: SetToken while Status runs concurrently (run with -race);
// every Status sees one whole token, and the last one set wins.
func TestGate_SetTokenSwapsUnderLoad(t *testing.T) {
	now := time.Now()
	good, reg := signed(t, License{Licensee: "ACME", Features: []string{FeatureAirgapUpdates}, IssuedAt: now.Add(-time.Hour), NotAfter: now.Add(100 * 24 * time.Hour)})
	g := NewGate("", reg, "", 0)
	if g.Status().State != StateNone || g.Token() != "" {
		t.Fatal("premise: empty gate")
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 200 {
				if s := g.Status().State; s != StateNone && s != StateActive {
					t.Errorf("a swap exposed a partial token: %s", s)
				}
			}
		})
	}
	for i := range 200 {
		if i%2 == 0 {
			g.SetToken(good)
		} else {
			g.SetToken("")
		}
	}
	g.SetToken(good)
	wg.Wait()
	if !g.HasFeature(FeatureAirgapUpdates) || g.Token() != good {
		t.Fatalf("last token set must win, got %+v", g.Status())
	}
}

// TestCheck: well-formed and signed is enough, whatever the dates say; a truncated or
// foreign-signed token is not.
func TestCheck(t *testing.T) {
	issued := time.Unix(1_800_000_000, 0).UTC()
	token, reg := signed(t, License{Licensee: "ACME", IssuedAt: issued, NotAfter: issued.Add(time.Hour)})
	if err := Check(token, reg); err != nil {
		t.Fatalf("an expired but signed licence is well formed: %v", err)
	}
	foreign, _ := signed(t, License{Licensee: "ACME", IssuedAt: issued, NotAfter: issued.Add(time.Hour)})
	for name, tok := range map[string]string{"truncated": token[:len(token)/2], "half signature": token[:len(token)-10], "empty": "", "foreign key": foreign} {
		if err := Check(tok, reg); err == nil {
			t.Fatalf("%s token must not pass Check", name)
		}
	}
}
