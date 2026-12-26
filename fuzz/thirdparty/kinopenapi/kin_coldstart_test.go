package kinhostile

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/resguard"
)

// kinWarmup holds the schemas kinWarm runs. It exercises the paths whose first use in
// a process allocates one-time state inside VisitJSON: a pattern naming an unknown
// unicode property (steady state ~14 mallocs, first call in a process ~205; the cause
// was not traced into the library, it was measured), a valid pattern and a plain
// validation error. The latter two were measured cheap cold and are kept as cheap
// insurance.
var kinWarmup = [][2]string{
	{`{"type":"string","pattern":"\\p{Foo}"}`, `"x"`},
	{`{"type":"string","pattern":"^a+$"}`, `"b"`},
	{`{"type":"string","minLength":5}`, `""`},
}

var kinWarmOnce sync.Once

// kinWarm runs kinWarmup once per process, unmetered. A budget must hold for a cold
// process (internal/fuzzutil/resguard README, "Budgets must hold for a cold process"):
// every `go test -fuzz` worker is a fresh process whose first input is metered, and the
// committed budget was calibrated on warm samples, so without this the first input that
// reaches that path (a ~35-byte schema whose pattern names an unknown unicode
// property) read ~210 mallocs against a ceiling of 90 although the same call costs 14 once the process is warm.
// Called before the first metered input of the fuzz target and by the calibration, so
// both see the same warm state.
//
// It does NOT hide input-dependent cost: only the one-time process state is paid here,
// every input still pays its own steady-state cost inside the metered window.
func kinWarm() {
	kinWarmOnce.Do(func() {
		for _, w := range kinWarmup {
			s := parseSchema([]byte(w[0]))
			if s == nil {
				continue
			}
			var inst any
			if json.Unmarshal([]byte(w[1]), &inst) != nil {
				continue
			}
			_ = s.VisitJSON(inst)
		}
	})
}

const (
	kinColdChildEnv = "KIN_COLDSTART_CHILD" // seed index to measure in the child
	kinColdWarmEnv  = "KIN_COLDSTART_WARM"  // "1": run kinWarm first, as the fuzz target does
)

// TestKinSeedsFirstInputWithinBudgetInFreshProcess proves the budget holds for a
// COLD process, the state of every fuzz worker's first input. Each seed is measured as
// the first VisitJSON of its own fresh process (a child of this test binary) against
// the committed ceiling.
//   - GREEN: with kinWarm, as the fuzz target runs, no seed trips the budget.
//   - RED: without kinWarm the hand-built invalid-pattern seed does (the gap this guards),
//     so the guard is shown to see the failure it exists for.
func TestKinSeedsFirstInputWithinBudgetInFreshProcess(t *testing.T) {
	if idx := os.Getenv(kinColdChildEnv); idx != "" {
		kinColdChild(t, idx)
		return
	}
	var redIdx = -1
	for i, sd := range kinSeeds() {
		if string(sd.schema) == `{"type":"string","pattern":"\\p{Foo}"}` {
			redIdx = i
		}
	}
	if redIdx < 0 {
		t.Fatal("the hand-built pattern seed is missing from kinSeeds()")
	}

	// RED: the old behaviour (no warm-up) fails the committed budget on that seed.
	if fired, line := runKinColdChild(t, redIdx, false); !fired {
		t.Fatalf("RED premise failed: seed %d no longer trips the budget in a fresh process without warm-up (%s)", redIdx, line)
	}

	// GREEN: every seed, warm-up on.
	for i := range kinSeeds() {
		if fired, line := runKinColdChild(t, i, true); fired {
			t.Errorf("seed %d trips the committed budget as the first input of a fresh process: %s", i, line)
		}
	}
}

func kinColdChild(t *testing.T, idxStr string) {
	idx, err := strconv.Atoi(idxStr)
	seeds := kinSeeds()
	if err != nil || idx < 0 || idx >= len(seeds) {
		t.Fatalf("bad %s=%q", kinColdChildEnv, idxStr)
	}
	budget, err := resguard.LoadBudget(budgetPath)
	if err != nil {
		t.Fatalf("load committed budget: %v", err)
	}
	if os.Getenv(kinColdWarmEnv) == "1" {
		kinWarm()
	}
	sd := seeds[idx]
	s := parseSchema(sd.schema)
	var inst any
	if s == nil || json.Unmarshal(sd.instance, &inst) != nil {
		fmt.Printf("KINCOLD fired=false mallocs=0 (seed not decodable)\n")
		return
	}
	p := resguard.New(t, resguard.Options{SampleEvery: 1})
	cost := p.Measure(len(sd.schema)+len(sd.instance), func() { _ = s.VisitJSON(inst) })
	fired := false
	budget.Check(func(string, ...any) { fired = true }, cost)
	fmt.Printf("KINCOLD fired=%t mallocs=%d alloc_bytes=%d\n", fired, cost.Mallocs, cost.AllocBytes)
}

func runKinColdChild(t *testing.T, idx int, warm bool) (fired bool, line string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestKinSeedsFirstInputWithinBudgetInFreshProcess$", "-test.count=1") // #nosec G204 G702 -- re-executes this test binary
	w := "0"
	if warm {
		w = "1"
	}
	cmd.Env = append(os.Environ(), kinColdChildEnv+"="+strconv.Itoa(idx), kinColdWarmEnv+"="+w)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child for seed %d: %v\n%s", idx, err, out)
	}
	for l := range strings.Lines(string(out)) {
		if strings.HasPrefix(l, "KINCOLD ") {
			l = strings.TrimSpace(l)
			return strings.Contains(l, "fired=true"), l
		}
	}
	t.Fatalf("child for seed %d printed no KINCOLD line:\n%s", idx, out)
	return false, ""
}
