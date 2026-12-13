package resguard

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
)

// Measurement seam for scripts/fuzzing/resguardmeasure. It is OFF unless
// one of the two environment variables below is set, and it never changes a
// verdict: with both unset every Check and New behaves exactly as before.
//
//   - CostLogEnv=1: every Budget.Check first prints one stderr line, "RESGUARDCOST "
//     plus a JSON object, with the input's cost for every meter the budget names
//     next to the ceiling Check applies to it. Check runs after Measure has
//     returned, so the line is never inside a measured window.
//   - SampleEveryEnv=N: New uses SampleEvery N instead of the harness's own value.
//     The tool sets 1 so that every seed of a replay is measured exactly; at the
//     harness's cadence (32 or 64) only the first input of a process is, which is why
//     a warm replay of the seeds says nothing about their cost.
const (
	CostLogEnv     = "RESGUARD_COSTLOG"
	SampleEveryEnv = "RESGUARD_SAMPLE_EVERY"
)

var (
	costLogOn           = os.Getenv(CostLogEnv) != ""
	sampleEveryOverride = envPositiveInt(SampleEveryEnv)
)

func envPositiveInt(name string) int {
	n, err := strconv.Atoi(os.Getenv(name))
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

// MeterCost is one meter's value for an input next to the ceiling Check applied.
type MeterCost struct {
	Value    float64 `json:"v"`
	Ceiling  float64 `json:"ceil"`
	Absolute bool    `json:"abs,omitempty"`
	Advisory bool    `json:"advisory,omitempty"`
}

// CostRecord is the payload of one RESGUARDCOST line.
type CostRecord struct {
	Target       string               `json:"target"`
	InputLen     int                  `json:"input_len"`
	Sampled      bool                 `json:"sampled"`
	AllocSampled bool                 `json:"alloc_sampled"`
	WindowShared bool                 `json:"window_shared,omitempty"`
	Meters       map[string]MeterCost `json:"meters"`
}

// CostLogPrefix starts every cost line on stderr.
const CostLogPrefix = "RESGUARDCOST "

// ceiling is the ceiling Check applies to meter m for an input of n bytes, and
// whether it is the absolute one. It restates Check's own computation (Check is left
// untouched); TestCostLogCeilingMatchesCheck pins the two to the same boundary.
func (b Budget) ceiling(m meterDesc, mb MeterBudget, n int) (allowed float64, absolute bool) {
	_, allowed = mb.exceeded(0, n, b.Factor)
	if mb.Mode != ModeAbsolute && byteMeters[m.name] {
		if capped := b.Factor*mb.Floor + MaxBytesPerInputByte*float64(n); capped > 0 && capped < allowed {
			allowed = capped
		}
	}
	return allowed, mb.Mode == ModeAbsolute && mb.AbsMax > 0
}

func (b Budget) logCost(c Cost) {
	rec := CostRecord{
		Target: b.Target, InputLen: c.InputLen, Sampled: c.Sampled,
		AllocSampled: c.AllocSampled, WindowShared: c.WindowShared,
		Meters: map[string]MeterCost{},
	}
	for _, m := range meterDescs {
		mb, ok := b.Meters[m.name]
		if !ok || m.skip(c) {
			continue
		}
		allowed, abs := b.ceiling(m, mb, c.InputLen)
		rec.Meters[m.name] = MeterCost{Value: m.get(c), Ceiling: allowed, Absolute: abs, Advisory: m.advisory}
	}
	data, err := json.Marshal(rec)
	if err != nil {
		fmt.Fprintf(os.Stderr, "resguard: %s: cannot encode cost record: %v\n", CostLogEnv, err)
		return
	}
	fmt.Fprintf(os.Stderr, "%s%s\n", CostLogPrefix, data)
}
