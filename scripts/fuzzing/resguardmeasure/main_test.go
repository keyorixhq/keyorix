package main

import (
	"slices"
	"testing"
)

// The shape below is what `go test -v` prints for a fuzz function replayed with
// RESGUARD_COSTLOG=1: stdout and stderr on one pipe, each seed subtest preceded by
// "=== RUN", the cost line printed by Budget.Check while that subtest runs.
const sampleOut = `=== RUN   FuzzToy
=== RUN   FuzzToy/seed#0
RESGUARDCOST {"target":"toy","input_len":5,"sampled":true,"alloc_sampled":true,"meters":{"alloc_bytes":{"v":1000,"ceil":4000}}}
=== NAME  FuzzToy
=== RUN   FuzzToy/seed#1
RESGUARDCOST {"target":"toy","input_len":9,"sampled":true,"alloc_sampled":true,"meters":{"alloc_bytes":{"v":3000,"ceil":4000}}}
    resguard_toy_test.go:9: RESGUARD toy: alloc_bytes 3000 over ceiling
--- FAIL: FuzzToy/seed#1 (0.00s)
--- PASS: FuzzToy/seed#0 (0.00s)
=== RUN   FuzzToy
=== RUN   FuzzToy/seed#0
RESGUARDCOST {"target":"toy","input_len":5,"sampled":true,"alloc_sampled":true,"meters":{"alloc_bytes":{"v":500,"ceil":4000}}}
--- PASS: FuzzToy/seed#0 (0.00s)
`

func TestParseAttributesCostLinesToSeedAndPass(t *testing.T) {
	p := parse([]byte(sampleOut))
	if want := []string{"FuzzToy/seed#0", "FuzzToy/seed#1"}; !slices.Equal(p.Seeds, want) {
		t.Fatalf("seeds = %v, want %v", p.Seeds, want)
	}
	if len(p.Samples) != 3 {
		t.Fatalf("samples = %d, want 3", len(p.Samples))
	}
	got := [][2]any{}
	for _, s := range p.Samples {
		got = append(got, [2]any{s.Test + "@" + string(rune('0'+s.Pass)), s.Meters["alloc_bytes"].Value})
	}
	want := [][2]any{{"FuzzToy/seed#0@1", 1000.0}, {"FuzzToy/seed#1@1", 3000.0}, {"FuzzToy/seed#0@2", 500.0}}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("sample %d = %v, want %v", i, got[i], want[i])
		}
	}
	if p.Failure["FuzzToy/seed#1#1"] == "" {
		t.Fatalf("the RESGUARD failure line was not captured: %v", p.Failure)
	}
	if p.Status["FuzzToy/seed#1#1"] != "FAIL" || p.Status["FuzzToy/seed#0#2"] != "PASS" {
		t.Fatalf("status = %v", p.Status)
	}
}

func mkResult(coldV, warmV, ceil float64, coldStatus string) *result {
	k := seedKey{Pkg: "p", Func: "FuzzX", Seed: "seed#0", Target: "t"}
	return &result{
		Cold:    map[seedKey]*state{k: {Meters: map[string]cell{"alloc_bytes": {V: coldV, Ceil: ceil}}, Status: coldStatus}},
		Warm:    map[seedKey]*state{k: {Meters: map[string]cell{"alloc_bytes": {V: warmV, Ceil: ceil}}, Status: "PASS"}},
		Targets: map[string]*budgetFile{},
	}
}

func flagsOf(res *result) []string {
	rows := buildRows(res)
	if len(rows) != 1 {
		return []string{"rows!=1"}
	}
	return rows[0].Flags
}

// The flag rules are the brief's: cold above 70% of ceiling, cold/warm above 1.5, and a
// seed that fails cold. Each case is green on a clean seed and red on its own breach.
func TestFlagRules(t *testing.T) {
	cases := []struct {
		name             string
		cold, warm, ceil float64
		status           string
		want             []string
	}{
		{"clean", 1000, 1000, 10000, "PASS", nil},
		{"cold-over-70pct", 7100, 7000, 10000, "PASS", []string{"COLD>70%"}},
		{"exactly-70pct-not-flagged", 7000, 7000, 10000, "PASS", nil},
		{"cold-warm-ratio", 3000, 1000, 10000, "PASS", []string{"COLD/WARM>1.5"}},
		{"ratio-below-noise-floor-ignored", 400, 10, 10000, "PASS", nil},
		{"fails-cold", 12000, 1000, 10000, "FAIL", []string{"COLD>70%", "COLD/WARM>1.5", "FAILS-COLD"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := flagsOf(mkResult(tc.cold, tc.warm, tc.ceil, tc.status))
			if !slices.Equal(got, tc.want) {
				t.Fatalf("flags = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestAdvisoryMetersAreNeverFlagged(t *testing.T) {
	res := mkResult(9000, 100, 10000, "FAIL")
	k := seedKey{Pkg: "p", Func: "FuzzX", Seed: "seed#0", Target: "t"}
	res.Cold[k].Meters["alloc_bytes"] = cell{V: 9000, Ceil: 10000, Advisory: true}
	if got := flagsOf(res); len(got) != 0 {
		t.Fatalf("advisory meter flagged: %v", got)
	}
}
