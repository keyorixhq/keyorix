package timingcheck

// Deterministic tests of the statistics and of the control gate. Nothing here reads
// the clock, so they are safe in normal `go test`; the timing measurements themselves
// are in the timingcheck-tagged files and never run by default.

import (
	"math"
	"math/rand/v2" // nosemgrep: go.lang.security.audit.crypto.math_random.math-random-used -- seeded PRNG for reproducible synthetic samples, never used for secrets
	"testing"
)

func normalSample(rng *rand.Rand, n int, mean, sd float64) []float64 {
	out := make([]float64, n)
	for i := range out {
		out[i] = mean + sd*rng.NormFloat64()
	}
	return out
}

// naiveWelch is the textbook formula, used to cross-check the sweep.
func naiveWelch(a, b []float64) float64 {
	mv := func(x []float64) (m, v float64) {
		for _, e := range x {
			m += e
		}
		m /= float64(len(x))
		for _, e := range x {
			v += (e - m) * (e - m)
		}
		return m, v / float64(len(x)-1)
	}
	ma, va := mv(a)
	mb, vb := mv(b)
	return (ma - mb) / math.Sqrt(va/float64(len(a))+vb/float64(len(b)))
}

func TestAnalyze_NoCropMatchesNaiveWelch(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	a := normalSample(rng, 5000, 100, 10)
	b := normalSample(rng, 4000, 101, 12)
	an := Analyze(a, b, []float64{100})
	if got, want := an.Crops[0].WelchT, naiveWelch(a, b); math.Abs(got-want) > 1e-6 {
		t.Fatalf("t=%v, naive=%v", got, want)
	}
	if an.Crops[0].NA != 5000 || an.Crops[0].NB != 4000 {
		t.Fatalf("100%% crop dropped samples: %d/%d", an.Crops[0].NA, an.Crops[0].NB)
	}
}

func TestAnalyze_NullDoesNotFlagAndShiftDoes(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	cfg := Config{}
	same1, same2 := normalSample(rng, 100000, 500, 30), normalSample(rng, 100000, 500, 30)
	if v := Classify(Analyze(same1, same2, nil), cfg); v != VerdictNone {
		t.Fatalf("identical distributions: verdict %s", v)
	}
	// A 0.5 ns shift on sd 30 over 100k samples per class: t is about 3.7*... pick a
	// shift that is unambiguous: 1 ns.
	slow := normalSample(rng, 100000, 501.5, 30)
	an := Analyze(slow, same2, nil)
	if v := Classify(an, cfg); v != VerdictLeak {
		t.Fatalf("1.5 ns shift: verdict %s (t=%.1f z=%.1f)", v, an.Max.WelchT, an.Max.MannWhitneyZ)
	}
	if an.Max.EffectNs < 1 || an.Max.EffectNs > 2 {
		t.Fatalf("effect %.2f ns, want about 1.5", an.Max.EffectNs)
	}
	if an.Max.MannWhitneyZ <= 0 {
		t.Fatalf("A is slower, MW z must be positive, got %.2f", an.Max.MannWhitneyZ)
	}
	// The same shift reversed flips both signs.
	rev := Analyze(same2, slow, nil)
	if rev.Max.WelchT >= 0 || rev.Max.MannWhitneyZ >= 0 {
		t.Fatalf("reversed classes must give negative t and z: %.2f %.2f", rev.Max.WelchT, rev.Max.MannWhitneyZ)
	}
}

func TestAnalyze_CroppingRemovesInterruptSpikes(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 6))
	a := normalSample(rng, 50000, 200, 5)
	b := normalSample(rng, 50000, 200, 5)
	// Class B takes a few huge spikes (preemption): uncropped variance explodes and the
	// 100% crop is blind to a real 1 ns shift that the 99% crop still sees.
	for i := range 200 {
		b[i] += 1e6
	}
	for i := range a {
		a[i] += 1
	}
	an := Analyze(a, b, nil)
	var uncropped, cropped CropStat
	for _, c := range an.Crops {
		switch c.Crop {
		case 100:
			uncropped = c
		case 99:
			cropped = c
		}
	}
	if math.Abs(uncropped.WelchT) >= math.Abs(cropped.WelchT) {
		t.Fatalf("cropping did not help: uncropped t=%.1f, 99%% t=%.1f", uncropped.WelchT, cropped.WelchT)
	}
	if an.Max.Crop == 100 {
		t.Fatalf("max crop should not be the uncropped one")
	}
}

func TestAnalyze_TiesFromCoarseClock(t *testing.T) {
	// Timer quantisation: only a handful of distinct values. The tie-corrected
	// Mann-Whitney z must stay finite, ~0 for identical distributions and large for a
	// shift in the mix.
	rng := rand.New(rand.NewPCG(7, 8))
	mk := func(n int, p float64) []float64 {
		out := make([]float64, n)
		for i := range out {
			out[i] = 100
			if rng.Float64() < p {
				out[i] = 142
			}
		}
		return out
	}
	null := Analyze(mk(100000, 0.3), mk(100000, 0.3), []float64{100})
	if z := null.Crops[0].MannWhitneyZ; math.IsNaN(z) || math.Abs(z) > 4 {
		t.Fatalf("null with ties: z=%v", z)
	}
	shift := Analyze(mk(100000, 0.32), mk(100000, 0.3), []float64{100})
	if z := shift.Crops[0].MannWhitneyZ; z < 4.5 {
		t.Fatalf("shifted mix with ties: z=%v, want a clear positive value", z)
	}
}

func TestAnalyze_QuantilesAndMedians(t *testing.T) {
	a := []float64{1, 2, 3, 4, 5}
	b := []float64{11, 12, 13, 14, 15}
	an := Analyze(a, b, []float64{100})
	if an.MedianA != 3 || an.MedianB != 13 || an.MedianDif != -10 {
		t.Fatalf("medians %v %v %v", an.MedianA, an.MedianB, an.MedianDif)
	}
	for _, q := range an.Quantiles {
		if math.Abs(q.DiffNs+10) > 1e-9 {
			t.Fatalf("quantile %v diff %v, want -10", q.P, q.DiffNs)
		}
	}
}

func TestAnalyze_TooFewSamples(t *testing.T) {
	an := Analyze([]float64{1}, []float64{2, 3}, nil)
	if len(an.Crops) != 0 || Classify(an, Config{}) != VerdictNone {
		t.Fatalf("a one-sample class must produce no statistics and no flag: %+v", an)
	}
}

func TestSplitNull_PassesOnIIDSample(t *testing.T) {
	rng := rand.New(rand.NewPCG(9, 10))
	a := normalSample(rng, 200000, 1000, 50)
	if v := Classify(SplitNull(a, Config{}, [2]uint64{1, 2}), Config{}); v != VerdictNone {
		t.Fatalf("split null of an iid sample flagged: %s", v)
	}
}

func TestSplitNull_CatchesDriftThatTheSplitCannotHide(t *testing.T) {
	// A sample whose two halves differ systematically BEFORE shuffling must still be
	// seen as one population after the random split: this proves the split is random
	// and not "first half vs second half".
	rng := rand.New(rand.NewPCG(11, 12))
	a := append(normalSample(rng, 100000, 1000, 50), normalSample(rng, 100000, 1020, 50)...)
	if v := Classify(SplitNull(a, Config{}, [2]uint64{3, 4}), Config{}); v != VerdictNone {
		t.Fatalf("split null must be order-independent, got %s", v)
	}
	// ...while the unshuffled halves would have been flagged.
	if v := Classify(Analyze(a[:100000], a[100000:], nil), Config{}); v != VerdictLeak {
		t.Fatalf("sanity: the raw halves should differ, got %s", v)
	}
}

func TestControlProblem(t *testing.T) {
	null := Target{Kind: KindControlNull}
	pos := Target{Kind: KindControlPositive}
	cases := []struct {
		name string
		t    Target
		v    string
		fail bool
	}{
		{"null quiet", null, VerdictNone, false},
		{"null flags", null, VerdictInconclusive, true},
		{"null leak", null, VerdictLeak, true},
		{"positive found", pos, VerdictLeak, false},
		{"positive missed", pos, VerdictNone, true},
		{"positive weak", pos, VerdictInconclusive, true},
		{"errored control", pos, VerdictError, true},
	}
	for _, c := range cases {
		if got := controlProblem(c.t, TargetResult{Verdict: c.v}) != ""; got != c.fail {
			t.Errorf("%s: failed=%v, want %v", c.name, got, c.fail)
		}
	}
}

func TestApplyControls_WithholdsEveryVerdictWhenAControlFails(t *testing.T) {
	yes, no := true, false
	r := &Report{Targets: []TargetResult{
		{Name: "a", Verdict: VerdictNone, NullPass: &yes},
		{Name: "b", Verdict: VerdictLeak, NullPass: &yes},
		{Name: "c", Verdict: VerdictInvalid},
	}}
	r.applyControls([]string{"control/positive/inproc (after): not detected"})
	if r.ControlsOK {
		t.Fatal("ControlsOK with a failure")
	}
	if r.Targets[0].Verdict != VerdictRefused || r.Targets[1].Verdict != VerdictRefused {
		t.Fatalf("verdicts must be withheld: %s %s", r.Targets[0].Verdict, r.Targets[1].Verdict)
	}
	if r.Targets[1].Raw != VerdictLeak {
		t.Fatalf("raw verdict must be kept for debugging, got %q", r.Targets[1].Raw)
	}
	if r.Targets[2].Verdict != VerdictInvalid {
		t.Fatalf("an invalid target stays invalid, got %s", r.Targets[2].Verdict)
	}

	ok := &Report{Targets: []TargetResult{
		{Name: "a", Verdict: VerdictNone, NullPass: &yes},
		{Name: "b", Verdict: VerdictNone, NullPass: &no},
		{Name: "c", Verdict: VerdictLeak, NullPass: &yes},
	}}
	ok.applyControls(nil)
	if !ok.ControlsOK || ok.Targets[0].Verdict != VerdictNone || ok.Targets[2].Verdict != VerdictLeak {
		t.Fatalf("passing controls must keep verdicts: %+v", ok.Targets)
	}
	if ok.Targets[1].Verdict != VerdictRefused {
		t.Fatalf("a target whose own split-null flagged must be withheld, got %s", ok.Targets[1].Verdict)
	}
}

func TestOutcomeCheck(t *testing.T) {
	tg := Target{CheckOutcome: true, WantA: 401, WantB: 401}
	good := &Samples{A: make([]float64, 1000), B: make([]float64, 1000), OutA: map[int]int{401: 1000}, OutB: map[int]int{401: 1000}}
	if _, ok := OutcomeCheck(tg, good); !ok {
		t.Fatal("clean outcomes rejected")
	}
	// 10 of 1000 rate-limited in one class: more than the tolerated 0.1%.
	bad := &Samples{A: make([]float64, 1000), B: make([]float64, 1000), OutA: map[int]int{401: 990, 429: 10}, OutB: map[int]int{401: 1000}}
	if _, ok := OutcomeCheck(tg, bad); ok {
		t.Fatal("a 429 mixed into class A must invalidate the run")
	}
	if _, ok := OutcomeCheck(Target{}, bad); !ok {
		t.Fatal("outcome checking is opt-in")
	}
}

func TestRun_ControlsAreMeasuredBeforeAndAfter(t *testing.T) {
	// A fake instance keeps this test off the clock's accuracy: it only checks the
	// orchestration (which controls run, how often, in which order).
	var order []string
	mk := func(name, kind string) Target {
		return Target{Name: name, Surface: SurfaceInProc, Kind: kind, N: 4, Batch: 1,
			New: func() (Instance, func(), error) {
				order = append(order, name)
				return fakeInstance{}, nil, nil
			}}
	}
	controls := []Target{mk("null", KindControlNull), mk("pos", KindControlPositive),
		{Name: "http-null", Surface: SurfaceHTTP, Kind: KindControlNull, N: 4, New: nil}}
	r := Run(controls, []Target{mk("t1", KindTarget)}, Config{}, nil, nil)
	want := []string{"null", "pos", "t1", "null", "pos"}
	if len(order) != len(want) {
		t.Fatalf("order %v, want %v (HTTP controls must not run without an HTTP target)", order, want)
	}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("order %v, want %v", order, want)
		}
	}
	if len(r.Controls) != 4 || len(r.Targets) != 1 {
		t.Fatalf("report shape: %d controls, %d targets", len(r.Controls), len(r.Targets))
	}
}

func TestRun_SurfaceWithoutControlsFailsClosed(t *testing.T) {
	mk := func(name, kind string) Target {
		return Target{Name: name, Surface: SurfaceInProc, Kind: kind, N: 4, Batch: 1,
			New: func() (Instance, func(), error) { return fakeInstance{}, nil, nil }}
	}
	r := Run([]Target{mk("null", KindControlNull)}, []Target{mk("t1", KindTarget)}, Config{}, nil, nil)
	if r.ControlsOK {
		t.Fatal("a surface with no POSITIVE control must not pass the controls gate")
	}
	if len(r.Targets) != 1 || r.Targets[0].Verdict != VerdictRefused {
		t.Fatalf("verdict must be withheld, got %+v", r.Targets)
	}
}

// TestFloor_ShiftAtReportedFloorIsFlaggedAt80Percent: the reported floor is the shift
// the verdict rule (|t| >= TWeak) detects with 80% power, so planting exactly that shift
// must be flagged in about 80% of runs, not the ~4% a 1.96-based figure gave.
func TestFloor_ShiftAtReportedFloorIsFlaggedAt80Percent(t *testing.T) {
	const runs, n = 200, 5000
	flagged := 0
	for seed := range uint64(runs) {
		rng := rand.New(rand.NewPCG(seed, 77))
		a := normalSample(rng, n, 1000, 50)
		b := normalSample(rng, n, 1000, 50)
		floor, _, _ := Floor(Analyze(a, b, nil), Config{})
		if floor <= 0 {
			t.Fatal("no floor")
		}
		for i := range a {
			a[i] += floor
		}
		if Classify(Analyze(a, b, nil), Config{}) != VerdictNone {
			flagged++
		}
	}
	t.Logf("shift == reported floor flagged in %d/%d runs", flagged, runs)
	if flagged*100 < 70*runs {
		t.Fatalf("a shift equal to the reported floor was flagged in %d/%d runs, want >= 70%%: the floor claims more than the rule detects", flagged, runs)
	}
}

func TestClaim_BoundNeverBelowObservedEffectPlusCI(t *testing.T) {
	// A real +30 shift that stays below the weak threshold must not be reported as
	// "no shift above a smaller number".
	rng := rand.New(rand.NewPCG(5, 6))
	a := normalSample(rng, 2000, 1030, 100)
	b := normalSample(rng, 2000, 1000, 100)
	an := Analyze(a, b, nil)
	floor, _, _ := Floor(an, Config{})
	at, ok := uncroppedStat(an)
	if !ok {
		t.Fatal("no uncropped crop")
	}
	if want := math.Abs(at.EffectNs) + at.CI95Ns; floor < want {
		t.Fatalf("bound %.1f below |effect|+CI95 = %.1f on the same sample", floor, want)
	}
}

type fakeInstance struct{}

func (fakeInstance) Prepare(Class) {}
func (fakeInstance) Do() int       { return 0 }
