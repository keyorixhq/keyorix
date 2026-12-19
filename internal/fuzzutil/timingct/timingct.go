// Package timingct is a small dudect-style timing oracle for secret-dependent
// comparisons. It is opt-in: Run skips unless KEYORIX_TIMING=1, so it never runs
// in CI. It measures two input classes (a fixed input and fresh random inputs)
// interleaved in batches, crops the slow tail, and applies Welch's t-test. A
// point is reported as "leak" only when every round exceeds the threshold with
// the same sign.
//
// Class design: Fixed is the near-match input (NearMatch: the secret with its last
// byte changed, the longest common prefix a failing comparison can see); the random
// class mismatches at the first byte almost always. Both classes are REJECTED, so a
// difference in time is a difference in how far the comparison looked, never in the
// boolean outcome the caller observes anyway. (A fixed class equal to the secret would
// flag every function whose accepted path does more work than its rejected path.) Both
// classes are measured from pools of the same size and shape, so the fixed class is
// not served from hotter caches than the random one.
//
// Hashed points (the input is hashed before it is compared) cannot leak a prefix of
// the secret through the comparison, so for those both classes use fresh inputs
// (Target.Class0) and the oracle checks only that accept and reject cost the same.
//
// Limits: a negative result is "no constant shift above the detection floor with
// N samples on this machine", never "constant time". See docs/fuzzing/timing-oracle.md.
package timingct

import (
	"crypto/rand"
	"fmt"
	"math"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"
)

// GateEnv gates every measurement. Unset or not "1": Run skips. (Not named
// EnvVar: server's secret-file guard resolves selector names against a
// module-wide const table, and kp.EnvVar in internal/encryptionops would match.)
const GateEnv = "KEYORIX_TIMING"

// DefaultThreshold is the per-round |t| above which a round counts as flagged.
// 4.5 is the dudect convention (two-sided p of about 7e-6 for one test). The maximum
// over the crops inflates that, so a point is flagged only when ALL rounds exceed it
// with the same sign: for a constant-time function the chance of that is tiny, and a
// real shift reproduces in every round.
const DefaultThreshold = 4.5

// DefaultCrops are the percentiles of the combined sample kept for the t-test
// (100 = no cropping). The crop with the largest |t| is reported for the round.
var DefaultCrops = []float64{100, 99, 95, 90}

// Config holds the sample sizes. Zero fields take the smoke defaults.
type Config struct {
	Rounds    int     // independent rounds (default 3)
	Batches   int     // timed batches per round, both classes together (default 100000)
	BatchSize int     // operations per timed batch (default 64)
	Warmup    int     // untimed batches before each round (default 500)
	Threshold float64 // per-round |t| threshold (default DefaultThreshold)
}

// WithDefaults fills zero fields, then applies KEYORIX_TIMING_ROUNDS, _BATCHES and
// _BATCH_SIZE overrides, so a server run scales the sample without code changes.
func (c Config) WithDefaults() Config {
	def := func(v *int, d int, env string) {
		if *v == 0 {
			*v = d
		}
		if s := os.Getenv(env); s != "" {
			if n, err := strconv.Atoi(s); err == nil && n > 0 {
				*v = n
			}
		}
	}
	def(&c.Rounds, 3, GateEnv+"_ROUNDS")
	def(&c.Batches, 100000, GateEnv+"_BATCHES")
	def(&c.BatchSize, 64, GateEnv+"_BATCH_SIZE")
	if c.Warmup == 0 {
		c.Warmup = 500
	}
	if c.Threshold == 0 {
		c.Threshold = DefaultThreshold
	}
	return c
}

// NearMatch returns a copy of b with its last byte flipped (xor 1).
func NearMatch(b []byte) []byte {
	out := append([]byte(nil), b...)
	if n := len(out); n > 0 {
		out[n-1] ^= 1
	}
	return out
}

// NearMatchHex returns a copy of the hex string b with its last digit changed to
// another hex digit, so the result keeps the shape of a real MAC.
func NearMatchHex(b []byte) []byte {
	out := append([]byte(nil), b...)
	if n := len(out); n > 0 {
		out[n-1] = '0'
		if b[n-1] == '0' {
			out[n-1] = '1'
		}
	}
	return out
}

// RandomHex fills dst with random lowercase hex characters (a Target.Random for
// hex-encoded MACs, so the random class has the same shape as a real signature).
func RandomHex(dst []byte) {
	_, _ = rand.Read(dst)
	for i, v := range dst {
		dst[i] = "0123456789abcdef"[v&15]
	}
}

// Target describes one comparison point.
type Target struct {
	Name   string
	Fixed  []byte           // class 0 input
	Random func(dst []byte) // fills dst with a class 1 input; nil = crypto/rand bytes
	// Class0 fills dst with a class 0 input; nil = copy Fixed. Use it when the point
	// preprocesses the input before the secret-dependent step (hashing, parsing): a
	// repeated fixed input then trains the branch predictor and caches and reads as a
	// difference that has nothing to do with the secret. Fixed still sets the length.
	Class0 func(dst []byte)
	Op     func(in []byte) // the operation under test; must not retain in
}

// Round is the outcome of one round.
type Round struct {
	T       float64 // Welch t at the crop with the largest |t| (class 0 minus class 1)
	Crop    float64 // percentile of that crop
	N0, N1  int     // samples kept per class at that crop
	Mean0   float64 // mean ns per operation, class 0
	Mean1   float64
	Effect  float64 // Mean0 - Mean1, ns per operation
	Dropped int     // samples removed by the crop
}

// Result is the verdict over all rounds.
type Result struct {
	Name      string
	Cfg       Config
	Rounds    []Round
	Leak      bool    // every round |T| >= Threshold, same sign
	MinAbsT   float64 // smallest |T| over the rounds
	Threshold float64
}

// String is the one-line report.
func (r Result) String() string {
	v := "no leak"
	if r.Leak {
		v = "LEAK"
	}
	s := fmt.Sprintf("%s: %s (threshold %.1f, min|t| %.2f; rounds=%d batches=%d batchsize=%d)",
		r.Name, v, r.Threshold, r.MinAbsT, r.Cfg.Rounds, r.Cfg.Batches, r.Cfg.BatchSize)
	for i, rd := range r.Rounds {
		s += fmt.Sprintf("\n  round %d: t=%+.2f crop=p%.0f effect=%+.2f ns/op n=%d/%d", i+1, rd.T, rd.Crop, rd.Effect, rd.N0, rd.N1)
	}
	return s
}

// Enabled reports whether KEYORIX_TIMING=1.
func Enabled() bool { return os.Getenv(GateEnv) == "1" }

// Run skips unless KEYORIX_TIMING=1, otherwise measures tg, logs the report and
// returns the result. The caller asserts on Result.Leak.
func Run(t *testing.T, tg Target, cfg Config) Result {
	t.Helper()
	if !Enabled() {
		t.Skip("timing oracle is opt-in: set " + GateEnv + "=1 (never runs in CI)")
	}
	res := Measure(tg, cfg)
	t.Log(res.String())
	return res
}

// Measure runs the rounds without any gating.
func Measure(tg Target, cfg Config) Result {
	cfg = cfg.WithDefaults()
	res := Result{Name: tg.Name, Cfg: cfg, Threshold: cfg.Threshold}
	for r := 0; r < cfg.Rounds; r++ {
		res.Rounds = append(res.Rounds, round(tg, cfg))
	}
	res.MinAbsT = math.Inf(1)
	pos, neg := 0, 0
	for _, rd := range res.Rounds {
		res.MinAbsT = math.Min(res.MinAbsT, math.Abs(rd.T))
		if rd.T >= cfg.Threshold {
			pos++
		}
		if rd.T <= -cfg.Threshold {
			neg++
		}
	}
	res.Leak = pos == cfg.Rounds || neg == cfg.Rounds
	return res
}

func round(tg Target, cfg Config) Round {
	n := len(tg.Fixed)
	pool := make([][]byte, cfg.BatchSize)
	for i := range pool {
		pool[i] = make([]byte, n)
	}
	randFill := tg.Random
	if randFill == nil {
		randFill = func(dst []byte) { _, _ = rand.Read(dst) }
	}
	// fill builds one batch of class c outside the clock. Both classes do the same
	// work: every slot is first filled by the random source (syscalls, allocations,
	// cache traffic), and class 0 then overwrites it with Fixed. Otherwise the random
	// class would start each timed batch from a more disturbed cache and predictor.
	buf := make([]byte, n*cfg.BatchSize)
	fill := func(c byte) {
		if tg.Random == nil {
			_, _ = rand.Read(buf)
		}
		for i, p := range pool {
			if tg.Random == nil {
				copy(p, buf[i*n:(i+1)*n])
			} else {
				randFill(p)
			}
			if c == 0 {
				if tg.Class0 != nil {
					tg.Class0(p)
				} else {
					copy(p, tg.Fixed)
				}
			}
		}
	}
	sched := make([]byte, cfg.Batches+cfg.Warmup)
	_, _ = rand.Read(sched)

	timed := func(c byte) float64 {
		fill(c)
		start := time.Now()
		for _, p := range pool {
			tg.Op(p)
		}
		return float64(time.Since(start).Nanoseconds()) / float64(cfg.BatchSize)
	}
	for i := 0; i < cfg.Warmup; i++ {
		timed(sched[i] & 1)
	}
	var a, b []float64
	for i := 0; i < cfg.Batches; i++ {
		c := sched[cfg.Warmup+i] & 1 // interleaved: the class is a coin flip per batch
		d := timed(c)
		if c == 0 {
			a = append(a, d)
		} else {
			b = append(b, d)
		}
	}
	return Analyze(a, b, DefaultCrops)
}

// Analyze crops the combined sample at each percentile and returns the round for the
// crop with the largest |t|. Samples are ns per operation, class 0 and class 1.
func Analyze(a, b []float64, crops []float64) Round {
	all := make([]float64, 0, len(a)+len(b))
	all = append(all, a...)
	all = append(all, b...)
	slices.Sort(all)
	var best Round
	for i, p := range crops {
		limit := math.Inf(1)
		if p < 100 && len(all) > 0 {
			idx := int(math.Ceil(p/100*float64(len(all)))) - 1
			limit = all[max(0, min(idx, len(all)-1))]
		}
		ka, kb := keep(a, limit), keep(b, limit)
		t, m0, m1 := Welch(ka, kb)
		rd := Round{T: t, Crop: p, N0: len(ka), N1: len(kb), Mean0: m0, Mean1: m1, Effect: m0 - m1,
			Dropped: len(a) + len(b) - len(ka) - len(kb)}
		if i == 0 || math.Abs(rd.T) > math.Abs(best.T) {
			best = rd
		}
	}
	return best
}

func keep(x []float64, limit float64) []float64 {
	out := make([]float64, 0, len(x))
	for _, v := range x {
		if v <= limit {
			out = append(out, v)
		}
	}
	return out
}

// Welch returns Welch's t for (a - b) and the two means. It returns t=0 when either
// sample has fewer than two points or both variances are zero.
func Welch(a, b []float64) (t, meanA, meanB float64) {
	ma, va := meanVar(a)
	mb, vb := meanVar(b)
	if len(a) < 2 || len(b) < 2 {
		return 0, ma, mb
	}
	se := math.Sqrt(va/float64(len(a)) + vb/float64(len(b)))
	if se == 0 {
		return 0, ma, mb
	}
	return (ma - mb) / se, ma, mb
}

func meanVar(x []float64) (mean, variance float64) {
	if len(x) == 0 {
		return 0, 0
	}
	for _, v := range x {
		mean += v
	}
	mean /= float64(len(x))
	if len(x) < 2 {
		return mean, 0
	}
	for _, v := range x {
		variance += (v - mean) * (v - mean)
	}
	return mean, variance / float64(len(x)-1)
}
