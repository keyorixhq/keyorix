// Package timingcheck is an opt-in, dudect-style timing-leak measurement harness
// (Reparaz, Balasch, Yarom: "Dude, is my code constant time?", DATE 2017) for
// Keyorix's secret comparisons and pre-authentication lookups.
//
// The package holds only the generic machinery: a two-class sampler that interleaves
// the classes in random order, percentile cropping, a Welch t-test next to a
// Mann-Whitney / percentile comparison, built-in NULL and POSITIVE controls, and a
// JSON report. The targets themselves live in this package's tagged test files
// (build tag timingcheck, env TIMING_CHECK=1) so that nothing here runs in normal
// builds, `go test ./...` or CI. Runbook: docs/fuzzing/timing-measurement.md.
//
// What a result means: a negative result is "no leak above FloorNs with N samples per
// class on this machine under these conditions", never "constant time".
package timingcheck

import (
	"fmt"
	"io"
	"math"
	"math/rand/v2" // nosemgrep: go.lang.security.audit.crypto.math_random.math-random-used -- seeded, recorded PRNG for the sample schedule shuffle in a measurement harness, never used for secrets
	"runtime"
	"slices"
	"time"
)

// Class names the two input classes of a target. By convention class A is the
// "suspected slow" input (long correct prefix, existing user) and class B the
// baseline (random input, missing user).
type Class int

const (
	ClassA Class = iota
	ClassB
)

// Instance is one prepared measurement subject. Prepare builds the input for the next
// operation OUTSIDE the clock; Do performs exactly the operation under test INSIDE the
// clock and returns a small outcome code (HTTP status, 0/1 for a bool) that the
// harness tallies per class. With Target.Batch > 1, Do is called Batch times in a row
// on the same prepared input, so it must be repeatable.
type Instance interface {
	Prepare(c Class)
	Do() int
}

// Surface values.
const (
	SurfaceInProc = "inproc"
	SurfaceHTTP   = "http"
)

// Kinds.
const (
	KindTarget          = "target"
	KindControlNull     = "control-null"
	KindControlPositive = "control-positive"
)

// Target describes one measurement.
type Target struct {
	Name    string
	Surface string
	Kind    string
	// Code lists the production file:line references the target exercises.
	Code           []string
	ClassA, ClassB string
	// N is the number of timed samples per class; Batch the operations per clock reading.
	N, Batch int
	// CheckOutcome makes the run INVALID when the outcome codes seen in a class differ
	// from WantA/WantB in more than MaxOutcomeMismatch of the samples (for HTTP: a
	// rate-limited 429 mixed into one class would be measured as a "leak").
	CheckOutcome   bool
	WantA, WantB   int
	New            func() (Instance, func(), error)
	PlantedEffectN string // free text for controls: what was planted
}

// MaxOutcomeMismatch is the tolerated share of unexpected outcome codes per class.
const MaxOutcomeMismatch = 0.001

// Config holds the run-wide parameters.
type Config struct {
	Warmup int       // discarded operations per class before sampling
	Crops  []float64 // nil: DefaultCrops
	// Seed seeds the schedule shuffle; zero values mean "random, recorded in the report".
	Seed [2]uint64
	// Thresholds; zero values mean the defaults below.
	TStrong, TWeak float64
}

const (
	defaultTStrong = 10.0 // dudect: "definitely leaky"
	defaultTWeak   = 4.5  // dudect: "probably leaky"
)

func (c Config) thresholds() (strong, weak float64) {
	strong, weak = c.TStrong, c.TWeak
	if strong == 0 {
		strong = defaultTStrong
	}
	if weak == 0 {
		weak = defaultTWeak
	}
	return strong, weak
}

// Samples is the raw outcome of Measure.
type Samples struct {
	A, B       []float64 // ns per operation
	OutA, OutB map[int]int
	Seed       [2]uint64
	Duration   time.Duration
}

// Measure runs the dudect loop for one target: n samples of each class, interleaved
// in a uniformly random order, each timed with the monotonic clock. Progress goes to
// log (nil: silent).
func Measure(t Target, cfg Config, log io.Writer) (*Samples, error) {
	if t.N < 2 {
		return nil, fmt.Errorf("target %s: N=%d, need at least 2 per class", t.Name, t.N)
	}
	batch := max(t.Batch, 1)
	inst, cleanup, err := t.New()
	if err != nil {
		return nil, fmt.Errorf("target %s: setup: %w", t.Name, err)
	}
	if cleanup != nil {
		defer cleanup()
	}
	seed := cfg.Seed
	if seed == [2]uint64{} {
		seed = [2]uint64{rand.Uint64(), rand.Uint64()} // #nosec G404 -- schedule-shuffle seed, recorded in the report for reproducibility, not security-sensitive
	}
	rng := rand.New(rand.NewPCG(seed[0], seed[1])) // #nosec G404 -- seed-reproducible sample schedule for a measurement harness, not security-sensitive

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	runtime.GC()

	for range cfg.Warmup {
		for _, c := range []Class{ClassA, ClassB} {
			inst.Prepare(c)
			for range batch {
				inst.Do()
			}
		}
	}

	sched := make([]Class, 0, 2*t.N)
	for range t.N {
		sched = append(sched, ClassA, ClassB)
	}
	rng.Shuffle(len(sched), func(i, j int) { sched[i], sched[j] = sched[j], sched[i] })

	s := &Samples{
		A: make([]float64, 0, t.N), B: make([]float64, 0, t.N),
		OutA: map[int]int{}, OutB: map[int]int{}, Seed: seed,
	}
	start := time.Now()
	step := max(len(sched)/4, 1)
	for i, c := range sched {
		inst.Prepare(c)
		var out int
		t0 := time.Now()
		for range batch {
			out = inst.Do()
		}
		d := time.Since(t0)
		ns := float64(d.Nanoseconds()) / float64(batch)
		if c == ClassA {
			s.A = append(s.A, ns)
			s.OutA[out]++
		} else {
			s.B = append(s.B, ns)
			s.OutB[out]++
		}
		if log != nil && i > 0 && i%step == 0 {
			_, _ = fmt.Fprintf(log, "  [%s] %d%% (%d/%d samples, %s elapsed)\n",
				t.Name, i*100/len(sched), i, len(sched), time.Since(start).Round(time.Second))
		}
	}
	s.Duration = time.Since(start)
	return s, nil
}

// Verdict values.
const (
	VerdictNone         = "no_leak_detected"
	VerdictInconclusive = "inconclusive"
	VerdictLeak         = "leak_detected"
	VerdictRefused      = "refused_controls_failed"
	VerdictInvalid      = "invalid_outcome_mismatch"
	VerdictError        = "error"
)

// Classify turns an Analysis into a verdict using the crop with the largest |t|:
// leak when |t| >= strong and the Mann-Whitney z (>= weak) agrees in sign;
// inconclusive when |t| >= weak or |z| >= weak; otherwise no leak detected.
func Classify(an Analysis, cfg Config) string {
	strong, weak := cfg.thresholds()
	m := an.Max
	t, z := math.Abs(m.WelchT), math.Abs(m.MannWhitneyZ)
	sameSign := (m.WelchT >= 0) == (m.MannWhitneyZ >= 0)
	switch {
	case t >= strong && z >= weak && sameSign:
		return VerdictLeak
	case t >= weak || z >= weak:
		return VerdictInconclusive
	}
	return VerdictNone
}

// power80 is the one-sided normal quantile for 80% power.
const power80 = 0.84

// cropFloor is the bound a negative result states at one crop: the larger of
//   - the smallest constant A-B shift the verdict rule would flag with 80% power,
//     (TWeak+0.84)*SE: the rule flags at |t| >= TWeak, not at the 1.96 of a plain
//     two-sided test, so a shift smaller than this is missed most of the time; and
//   - the observed |effect| plus its 95% CI half-width, so the bound is never below
//     what the same crop actually measured.
//
// It assumes independent samples (the Welch standard error). Zero when SE is unknown.
func cropFloor(c CropStat, weak float64) float64 {
	if c.SEns <= 0 {
		return 0
	}
	return max((weak+power80)*c.SEns, math.Abs(c.EffectNs)+c.CI95Ns)
}

// uncroppedStat is the crop that keeps the whole sample (100), or the first crop when
// the caller's list has none.
func uncroppedStat(an Analysis) (CropStat, bool) {
	for _, c := range an.Crops {
		if c.Crop == 100 {
			return c, true
		}
	}
	if len(an.Crops) > 0 {
		return an.Crops[0], true
	}
	return CropStat{}, false
}

// Floor is the number a negative result is stated against: uncropped is the bound at
// the crop that keeps the whole sample (see cropFloor). That is the figure that holds
// for a constant shift: a trimmed crop cuts part of a shifted class out of the kept
// range, so its effect is attenuated and its bound optimistic (a shift equal to the
// best cropped bound was flagged in only ~60% of simulated runs). bestCropped is the
// smallest bound over all crops, at bestCrop percent: it only holds if the crop does
// not attenuate the leak (noise made of rare tail spikes), so quote it as a best case.
func Floor(an Analysis, cfg Config) (uncropped, bestCropped, bestCrop float64) {
	_, weak := cfg.thresholds()
	if c, ok := uncroppedStat(an); ok {
		uncropped = cropFloor(c, weak)
	}
	for _, c := range an.Crops {
		f := cropFloor(c, weak)
		if f > 0 && (bestCropped == 0 || f < bestCropped) {
			bestCropped, bestCrop = f, c.Crop
		}
	}
	return uncropped, bestCropped, bestCrop
}

// SplitNull is the per-target NULL control: the class A samples shuffled and cut into
// two halves, which are then compared exactly like the real classes. Both halves are
// the same class, so any flag is the tool's (or the machine's) doing, not the code's.
func SplitNull(a []float64, cfg Config, seed [2]uint64) Analysis {
	c := slices.Clone(a)
	rng := rand.New(rand.NewPCG(seed[0]^0x9e3779b97f4a7c15, seed[1]+1)) // #nosec G404 -- seed-reproducible NULL-control split for a measurement harness, not security-sensitive
	rng.Shuffle(len(c), func(i, j int) { c[i], c[j] = c[j], c[i] })
	h := len(c) / 2
	return Analyze(c[:h], c[h:2*h], cfg.Crops)
}

// OutcomeCheck verifies the outcome codes of both classes against the target's
// expectation. It returns a note and whether the samples are usable.
func OutcomeCheck(t Target, s *Samples) (string, bool) {
	if !t.CheckOutcome {
		return "", true
	}
	var bad []string
	for _, c := range []struct {
		name string
		want int
		got  map[int]int
		n    int
	}{{"A", t.WantA, s.OutA, len(s.A)}, {"B", t.WantB, s.OutB, len(s.B)}} {
		other := c.n - c.got[c.want]
		if float64(other) > MaxOutcomeMismatch*float64(c.n) {
			bad = append(bad, fmt.Sprintf("class %s: %d of %d samples returned %v, want %d", c.name, other, c.n, c.got, c.want))
		}
	}
	if len(bad) > 0 {
		return fmt.Sprintf("%v", bad), false
	}
	return "", true
}
