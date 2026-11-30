package resguard

import (
	"fmt"
	"strings"
	"testing"
)

var cheapAllocSink []byte

// An input off the sampling cadence that allocates heavily must still be measured, or the
// budget never sees it (azcore NewResponseError, Azure/azure-sdk-for-go#28052).
func TestOffCadenceHeavyAllocIsMeasured(t *testing.T) {
	p := New(t, Options{SampleEvery: 1 << 20}) // only input 0 is on cadence
	p.Measure(10, func() {})                   // consume the cadence slot
	c := p.Measure(10, func() { cheapAllocSink = make([]byte, 192<<20) })
	if !c.AllocSampled || c.AllocBytes < 192<<20 {
		t.Fatalf("off-cadence 192 MiB alloc not measured: sampled=%v alloc=%d", c.AllocSampled, c.AllocBytes)
	}
	// Green control: a cheap off-cadence input stays unmeasured, as before.
	c = p.Measure(10, func() { cheapAllocSink = make([]byte, 1<<10) })
	if c.AllocSampled {
		t.Fatalf("cheap off-cadence input should stay unsampled, got alloc=%d", c.AllocBytes)
	}
}

// The cheap counter is process-wide, so an off-cadence reading is only as good as the
// margin between cheapAllocReport and the largest absolute budget it can be judged
// against. server/authzdiff's alloc_bytes abs_max is that budget today; require 2x.
func TestCheapAllocReportClearsAuthzBudget(t *testing.T) {
	b, err := LoadBudget("../../../server/authzdiff/testdata/resguard-authz-diff.json")
	if err != nil {
		t.Fatal(err)
	}
	m, ok := b.Meters["alloc_bytes"]
	if !ok || m.Mode != ModeAbsolute {
		t.Fatalf("authz alloc_bytes budget is not an absolute meter: %+v", m)
	}
	if need := 2 * m.AbsMax; float64(cheapAllocReport) < need {
		t.Fatalf("cheapAllocReport=%d is below 2x the authz absolute alloc budget (%.0f): an off-cadence input would be judged on the noisy process-wide counter", cheapAllocReport, need)
	}
}

// A budget calibrated on 1-byte seeds has per_byte == floor; without the cap it allows
// ~Floor bytes of allocation per input byte.
func TestBytesPerInputByteCap(t *testing.T) {
	b := Budget{Target: "cap", Factor: 4, Meters: map[string]MeterBudget{
		"alloc_bytes": {Floor: 457448, PerByte: 457448},
	}}
	fail := func(c Cost) string {
		var msg string
		b.Check(func(f string, a ...any) { msg = fmt.Sprintf(f, a...) }, c)
		return msg
	}
	// Red: 617 MB for a 40 KB input (the azcore case) and 66 MB for a 4 KB one.
	for _, tc := range []struct {
		n     int
		alloc uint64
	}{{40000, 617e6}, {4000, 66e6}} {
		if m := fail(Cost{InputLen: tc.n, AllocBytes: tc.alloc, AllocSampled: true}); !strings.Contains(m, "RESGUARD") {
			t.Fatalf("input %d B allocating %d B passed the budget", tc.n, tc.alloc)
		}
	}
	// Green: benign inputs, including a 1 KB one at 3x floor and a parser-like 3 KiB/byte slope.
	for _, tc := range []struct {
		n     int
		alloc uint64
	}{{10, 3 * 457448}, {1024, 3 * 457448}, {40000, 120e6}} {
		if m := fail(Cost{InputLen: tc.n, AllocBytes: tc.alloc, AllocSampled: true}); m != "" {
			t.Fatalf("benign input %d B allocating %d B flagged: %s", tc.n, tc.alloc, m)
		}
	}
	// An explicit ModeAbsolute meter is not capped (its AbsMax is the product's own bound).
	b.Meters["alloc_bytes"] = MeterBudget{Floor: 457448, PerByte: 457448, AbsMax: 1e9, Mode: ModeAbsolute}
	if m := fail(Cost{InputLen: 40000, AllocBytes: 617e6, AllocSampled: true}); m != "" {
		t.Fatalf("ModeAbsolute meter must not be capped: %s", m)
	}
}
