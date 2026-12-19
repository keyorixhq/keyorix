package timingct

import (
	"math"
	"testing"
)

// The tests below are deterministic and read no clock.

func TestWelch_KnownValue(t *testing.T) {
	a := []float64{10, 11, 12, 13, 14}
	b := []float64{1, 2, 3, 4, 5}
	got, ma, mb := Welch(a, b)
	// means 12 and 3, both variances 2.5: se = sqrt(0.5+0.5) = 1, t = 9.
	if math.Abs(got-9) > 1e-9 || ma != 12 || mb != 3 {
		t.Fatalf("Welch = %v (%v, %v), want 9 (12, 3)", got, ma, mb)
	}
	if z, _, _ := Welch([]float64{1}, b); z != 0 {
		t.Fatalf("t with one sample = %v, want 0", z)
	}
	if z, _, _ := Welch([]float64{2, 2, 2}, []float64{2, 2, 2}); z != 0 {
		t.Fatalf("t with zero variance = %v, want 0", z)
	}
}

func TestAnalyze_CropRemovesTailSpikes(t *testing.T) {
	a := make([]float64, 0, 1000)
	b := make([]float64, 0, 1000)
	for i := 0; i < 1000; i++ {
		a = append(a, 100+float64(i%7))
		b = append(b, 100+float64((i+3)%7))
	}
	// 10 huge spikes in class 0 only: uncropped they dominate the variance.
	for i := 0; i < 10; i++ {
		a[i] = 1e6
	}
	full := Analyze(a, b, []float64{100})
	cropped := Analyze(a, b, []float64{99})
	if cropped.Dropped < 10 || math.Abs(cropped.Effect) > 5 || math.Abs(full.Effect) < 1000 {
		t.Fatalf("crop did not remove the spikes: full effect=%.1f cropped effect=%.1f dropped=%d",
			full.Effect, cropped.Effect, cropped.Dropped)
	}
}

func TestMeasure_VerdictRule(t *testing.T) {
	// Verdict logic only: a constant shift of 5 ns per op in class 0 over low noise.
	cfg := Config{Rounds: 3, Batches: 400, BatchSize: 4, Warmup: 1}.WithDefaults()
	if cfg.Threshold != DefaultThreshold {
		t.Fatalf("threshold default = %v", cfg.Threshold)
	}
	res := Result{Cfg: cfg, Threshold: cfg.Threshold}
	for _, tv := range [][]float64{{6, 7, 8}, {6, -7, 8}, {6, 7, 3}} {
		pos, neg := 0, 0
		for _, v := range tv {
			if v >= cfg.Threshold {
				pos++
			}
			if v <= -cfg.Threshold {
				neg++
			}
		}
		res.Leak = pos == len(tv) || neg == len(tv)
		want := tv[0] == 6 && tv[1] == 7 && tv[2] == 8
		if res.Leak != want {
			t.Fatalf("rounds %v: leak=%v, want %v", tv, res.Leak, want)
		}
	}
}

func TestRun_SkipsWithoutEnv(t *testing.T) {
	if Enabled() {
		t.Skip("KEYORIX_TIMING=1 set: the skip path is not reachable")
	}
	ran := false
	t.Run("gated", func(t *testing.T) {
		Run(t, Target{Name: "x", Fixed: []byte{1}, Op: func([]byte) { ran = true }}, Config{})
	})
	if ran {
		t.Fatal("Op ran although KEYORIX_TIMING is unset")
	}
}
