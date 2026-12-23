package sdkdiff

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func loadSpec(tb testing.TB) *Spec {
	tb.Helper()
	s, err := LoadSpec(filepath.Join(repoRoot(), "server", "http", "handlers", "openapi.yaml"))
	if err != nil {
		tb.Fatalf("load OpenAPI document: %v", err)
	}
	return s
}

// outcome is the result of running one sequence through every available leg.
type outcome struct {
	Seq      Sequence
	Findings []Finding
	// RawNondeterminism is raw against its own control: any entry means the
	// server (or the harness) gave two different answers to one sequence, which
	// is the only property checked when no SDK leg is present.
	RawNondeterminism []Finding
	Ran               []string
	Skipped           map[string]string
}

// Problems lists what FuzzSequence fails on: every raw-against-control
// difference (nothing downgrades those: both sides are the same client against
// the same server) and every SDK finding not already seen as noise.
func (o outcome) Problems() []string {
	var p []string
	for _, f := range o.RawNondeterminism {
		p = append(p, "raw leg differs from its own control: "+f.String())
	}
	for _, f := range o.Findings {
		if f.Class != Artefact {
			p = append(p, f.String())
		}
	}
	return p
}

// differential runs seq through the raw leg (twice: the second run is the
// control that separates harness noise from a real difference) and through
// every SDK leg that is present, and compares each against the raw leg.
func differential(tb testing.TB, spec *Spec, seq Sequence, raw *leg, sdkLegs []*leg) outcome {
	tb.Helper()
	ref := runSequence(tb, spec, seq, raw)
	control := runSequence(tb, spec, seq, raw)
	out := outcome{Seq: seq, Ran: []string{"raw"}, Skipped: map[string]string{}, RawNondeterminism: diff(ref, control)}
	for _, l := range sdkLegs {
		obs := runSequence(tb, spec, seq, l)
		if obs.Skipped != "" {
			out.Skipped[l.name] = obs.Skipped
			continue
		}
		out.Ran = append(out.Ran, l.name)
		out.Findings = append(out.Findings, Compare(ref, obs, control)...)
	}
	return out
}

// surveyParams is the deterministic grid the survey and the CI test walk: every
// flow, both scopes, and the pool entries that exercise the serialisers (empty
// and boundary strings, quoting, multi-byte, path-significant names).
func surveyParams() []Params {
	var ps []Params
	for flow := range flowsCount {
		for name := range NamePool {
			ps = append(ps, Params{Flow: flow, Scope: name % 2, Name: name, Value: name, Value2: name + 1, Desc: name, Updates: name % 3, Rotate: name%2 == 0, Delete: name%3 != 0, Reread: name%4 == 1, Restore: name%5 == 2, Rollbk: name%7 == 3, Role: name})
		}
	}
	return ps
}

func TestSequencesMatchOpenAPI(t *testing.T) {
	spec := loadSpec(t)
	for _, p := range surveyParams() {
		if _, err := Generate(spec, p); err != nil {
			t.Fatalf("generator output does not match the OpenAPI document (%+v): %v", p, err)
		}
	}
}

// The raw leg must be repeatable: two fresh worlds, same sequence, no
// difference after the masks. If this fails, every later comparison is noise.
func TestRawLegIsRepeatable(t *testing.T) {
	spec := loadSpec(t)
	raw, _ := allLegs(t)
	for flow := range flowsCount {
		seq, err := Generate(spec, Params{Flow: flow, Updates: 1, Rotate: true, Delete: true, Reread: true, Restore: true})
		if err != nil {
			t.Fatal(err)
		}
		a, b := runSequence(t, spec, seq, raw), runSequence(t, spec, seq, raw)
		if fs := diff(a, b); len(fs) != 0 {
			t.Fatalf("flow %s: raw leg differs from itself: %v", seq.Flow, fs)
		}
		if len(a.Steps) != len(seq.Steps) || a.State == "" {
			t.Fatalf("flow %s: incomplete observation", seq.Flow)
		}
	}
}

// Survey: walks the grid through every present leg. It never fails on a
// difference (a difference is a result, not a test failure); it logs only
// counts. With SDKDIFF_REPORT=<file> it writes the full detail there.
func TestSurvey(t *testing.T) {
	if os.Getenv("SDKDIFF_SURVEY") != "1" {
		t.Skip("survey is opt-in (SDKDIFF_SURVEY=1): it walks the whole grid through every present leg and takes minutes")
	}
	spec := loadSpec(t)
	raw, sdkLegs := allLegs(t)
	var rep strings.Builder
	counts := map[string]int{}
	skippedBy := map[string]string{}
	ran := map[string]bool{"raw": true}
	n := 0
	for _, p := range surveyParams() {
		seq, err := Generate(spec, p)
		if err != nil {
			t.Fatal(err)
		}
		o := differential(t, spec, seq, raw, sdkLegs)
		n++
		for _, r := range o.Ran {
			ran[r] = true
		}
		maps.Copy(skippedBy, o.Skipped)
		counts["RAW-NONDETERMINISM"] += len(o.RawNondeterminism)
		for _, f := range o.RawNondeterminism {
			fmt.Fprintf(&rep, "[RAW-NONDETERMINISM] %s seq=%+v\n  %s\n", seq.Flow, p, f.String())
		}
		for _, f := range o.Findings {
			counts[f.Class]++
			fmt.Fprintf(&rep, "[%s] %s seq=%+v\n  %s\n", f.Class, seq.Flow, p, f.String())
		}
	}
	t.Logf("sequences=%d findings=%v", n, counts)
	for _, k := range sortedKeys(skippedBy) {
		t.Logf("leg %s skipped: %s", k, skippedBy[k])
	}
	if path := os.Getenv("SDKDIFF_REPORT"); path != "" {
		hdr := fmt.Sprintf("sequences=%d\nlegs run: %s\n", n, strings.Join(sortedKeys(boolKeys(ran)), ","))
		for _, k := range sortedKeys(skippedBy) {
			hdr += fmt.Sprintf("leg skipped: %s: %s\n", k, skippedBy[k])
		}
		if err := os.WriteFile(path, []byte(hdr+rep.String()), 0o600); err != nil {
			t.Fatalf("write report: %v", err)
		}
	}
}

func boolKeys(m map[string]bool) map[string]string {
	o := map[string]string{}
	for k := range m {
		o[k] = ""
	}
	return o
}

func sortedKeys(m map[string]string) []string {
	k := make([]string, 0, len(m))
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}
