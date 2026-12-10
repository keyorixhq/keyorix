package resguard

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestCostLogCeilingMatchesCheck pins the ceiling the measurement seam reports to
// the boundary Budget.Check enforces: a value exactly at the reported ceiling
// passes, one byte over fires, for the slope, the capped slope and the absolute mode.
func TestCostLogCeilingMatchesCheck(t *testing.T) {
	cases := []struct {
		name string
		mb   MeterBudget
		n    int
		abs  bool
	}{
		{"slope", MeterBudget{Floor: 1000, PerByte: 10, AbsMax: 4000}, 10, false},
		{"slope-capped-per-byte", MeterBudget{Floor: 1000, PerByte: 100000, AbsMax: 4000}, 10, false},
		{"absolute", MeterBudget{Floor: 1000, PerByte: 10, AbsMax: 4000, Mode: ModeAbsolute}, 10, true},
		{"absolute-large-input", MeterBudget{Floor: 1000, PerByte: 10, AbsMax: 4000, Mode: ModeAbsolute}, 1 << 20, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := Budget{Target: "t", Factor: DefaultFactor, Meters: map[string]MeterBudget{"alloc_bytes": tc.mb}}
			m := meterDescs[0] // alloc_bytes
			if m.name != "alloc_bytes" {
				t.Fatalf("meterDescs[0] is %s, want alloc_bytes", m.name)
			}
			ceil, abs := b.ceiling(m, tc.mb, tc.n)
			if abs != tc.abs {
				t.Fatalf("absolute = %v, want %v", abs, tc.abs)
			}
			at := Cost{InputLen: tc.n, AllocSampled: true, AllocBytes: uint64(ceil)}
			over := at
			over.AllocBytes++
			if b.Check(func(string, ...any) {}, at) {
				t.Fatalf("a value exactly at the reported ceiling %.0f must pass Check", ceil)
			}
			if !b.Check(func(string, ...any) {}, over) {
				t.Fatalf("a value one over the reported ceiling %.0f must fire Check", ceil)
			}
		})
	}
}

// TestCostLogLine checks the RESGUARDCOST line the tool parses: target, input size,
// the sampling flags, and per-meter value/ceiling, with unmeasured meters left out.
func TestCostLogLine(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	b := Budget{Target: "toy", Factor: DefaultFactor, Meters: map[string]MeterBudget{
		"alloc_bytes": {Floor: 1000, AbsMax: 4000, Mode: ModeAbsolute},
		"live_heap":   {Floor: 500, AbsMax: 2000},
	}}
	b.logCost(Cost{InputLen: 7, AllocSampled: true, AllocBytes: 1234}) // Sampled false: live_heap unmeasured
	os.Stderr = old
	_ = w.Close()
	buf := make([]byte, 4096)
	n, _ := r.Read(buf)
	line := strings.TrimSpace(string(buf[:n]))
	if !strings.HasPrefix(line, CostLogPrefix) {
		t.Fatalf("line %q lacks prefix %q", line, CostLogPrefix)
	}
	var rec CostRecord
	if err := json.Unmarshal([]byte(strings.TrimPrefix(line, CostLogPrefix)), &rec); err != nil {
		t.Fatalf("decode %q: %v", line, err)
	}
	am, ok := rec.Meters["alloc_bytes"]
	if !ok || am.Value != 1234 || am.Ceiling != 4000 || !am.Absolute {
		t.Fatalf("alloc_bytes = %+v (present %v), want value 1234 ceiling 4000 absolute", am, ok)
	}
	if _, ok := rec.Meters["live_heap"]; ok {
		t.Fatalf("live_heap was not measured and must not be reported: %+v", rec.Meters)
	}
	if rec.Target != "toy" || rec.InputLen != 7 || !rec.AllocSampled || rec.Sampled {
		t.Fatalf("record header = %+v", rec)
	}
}
