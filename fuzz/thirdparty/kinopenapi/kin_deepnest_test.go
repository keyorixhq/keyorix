package kinhostile

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/resguard"
)

// The O-KIN-2 ceiling in testdata/resguard-kinopenapi.json is calibrated on the
// benign Keyorix-shaped seeds (benignKinCosts) and grows linearly with input size. A
// deeply nested composition schema checked against an instance it REJECTS costs more
// per input byte than that corpus shows (measured: 64 levels, 1123 mallocs against a
// ceiling of 1070; 681 levels, the deepest the 8 KiB schema bound allows, about 16
// thousand mallocs and 50 MB against a benign-slope ceiling of about 10 thousand
// mallocs). The cost is bounded by the harness schema bound, so this class gets its own
// budget, applied only to schemas whose decoded composition nests at least kinDeepNestMinDepth deep.
// Calibrating the one budget on these seeds instead would make its floor (p99 of the
// absolute values) the 50 MB worst case for every input, including a 5-byte schema.
const (
	deepNestBudgetPath = "testdata/resguard-kinopenapi-deepnest.json"

	// kinDeepNestMinDepth is the composition depth (kinCompositionDepth, schema levels of
	// the decoded schema) from which a schema is judged by the deep-nesting budget: the
	// depth of the smallest deep seed. Every benign seed is far below it
	// (TestKinDeepNestBudgetSelection).
	kinDeepNestMinDepth = 16
)

// kinMaxNestLevels is the deepest allOf/oneOf chain that fits maxSchemaBytes.
var kinMaxNestLevels = (maxSchemaBytes - len(`{"type":"object"}`)) / len(`{"allOf":[]}`)

// nestedComposition builds n levels of {kw:[ ... ]} around one object schema.
func nestedComposition(kw string, n int) []byte {
	var b strings.Builder
	for range n {
		b.WriteString(`{"` + kw + `":[`)
	}
	b.WriteString(`{"type":"object"}`)
	for range n {
		b.WriteString(`]}`)
	}
	return []byte(b.String())
}

// kinDeepNestSeeds is the nested-to-depth hostile class with an instance every level
// rejects (the number 6 is not an object): the shape FuzzOpenAPISchemaBoundedWork
// reached at 64 levels, and the same shape at 16 levels and at the bound.
func kinDeepNestSeeds() []kinSeed {
	six := []byte(`6`)
	return []kinSeed{
		{nestedComposition("allOf", 16), six},
		{nestedComposition("allOf", 64), six},
		{nestedComposition("allOf", kinMaxNestLevels), six},
		{nestedComposition("oneOf", kinMaxNestLevels), six},
	}
}

// kinDeepNestFuzzSeeds is what FuzzOpenAPISchemaBoundedWork seeds with. The bound-depth
// seeds of kinDeepNestSeeds take over a second each on a quiet machine (the cost grows
// with the square of the depth) and ten on a loaded CI leg, which trips the O-KIN-2b wall
// (superlinearWall) on machine load alone. The budget at the bound is still checked,
// without a wall, by TestKinDeepNestFailingInstanceWithinBudget and the calibration.
func kinDeepNestFuzzSeeds() []kinSeed {
	six := []byte(`6`)
	return []kinSeed{
		{nestedComposition("allOf", 16), six},
		{nestedComposition("allOf", 64), six},
		{nestedComposition("allOf", 128), six},
		{nestedComposition("oneOf", 128), six},
	}
}

// kinCompositionDepth is the deepest chain of schema levels below s (allOf, anyOf,
// oneOf, not, items, properties, additionalProperties), read from the DECODED schema.
// Bytes that decode to a non-schema value (enum, default, example, x- extensions, string
// contents) add nothing, so padding cannot raise it. Nil-safe; the cap only bounds the
// walk on a pathological value graph (the harness bound allows kinMaxNestLevels).
func kinCompositionDepth(s *openapi3.Schema) int {
	return kinSchemaDepth(s, 0)
}

const kinDepthCap = 4096

func kinSchemaDepth(s *openapi3.Schema, at int) int {
	if s == nil || at >= kinDepthCap {
		return 0
	}
	deepest := 0
	visit := func(r *openapi3.SchemaRef) {
		if r != nil && r.Value != nil {
			deepest = max(deepest, 1+kinSchemaDepth(r.Value, at+1))
		}
	}
	for _, group := range []openapi3.SchemaRefs{s.AllOf, s.AnyOf, s.OneOf} {
		for _, r := range group {
			visit(r)
		}
	}
	visit(s.Not)
	visit(s.Items)
	visit(s.AdditionalProperties.Schema)
	for _, r := range s.Properties {
		visit(r)
	}
	return deepest
}

// kinBudgetFor returns the budget that judges a decoded schema: the deep-nesting budget
// from kinDeepNestMinDepth composition levels, the benign budget otherwise. A missing
// file is an error, never a silent fall back to no ceiling.
func kinBudgetFor(s *openapi3.Schema) (resguard.Budget, error) {
	if kinCompositionDepth(s) >= kinDeepNestMinDepth {
		return loadDeepNestBudget()
	}
	return loadBenignBudget()
}

// Loaded once per process: the fuzz target selects a budget on every input.
var (
	loadBenignBudget   = sync.OnceValues(func() (resguard.Budget, error) { return resguard.LoadBudget(budgetPath) })
	loadDeepNestBudget = sync.OnceValues(func() (resguard.Budget, error) { return resguard.LoadBudget(deepNestBudgetPath) })
)

// deepNestKinCosts measures VisitJSON over the deep-nesting seeds for calibration.
func deepNestKinCosts(tb testing.TB) []resguard.Cost {
	tb.Helper()
	kinWarm()
	var costs []resguard.Cost
	for range 4 {
		for _, sd := range kinDeepNestSeeds() {
			s := parseSchema(sd.schema)
			var inst any
			if s == nil || json.Unmarshal(sd.instance, &inst) != nil {
				tb.Fatalf("deep-nesting seed must decode (schema %d bytes)", len(sd.schema))
			}
			p := resguard.New(tb, resguard.Options{SampleEvery: 1})
			costs = append(costs, p.Measure(len(sd.schema)+len(sd.instance), func() { _ = s.VisitJSON(inst) }))
		}
	}
	return costs
}

// deepNestBudget derives the deep-nesting budget. Its ceiling is absolute (p99 of the
// samples times the factor, no per-byte term) because the cost is set by the depth,
// and the harness bound on the schema size is what bounds the depth.
func deepNestBudget(tb testing.TB) resguard.Budget {
	tb.Helper()
	b := resguard.Calibrate("kin_visitjson_deepnest", deepNestKinCosts(tb), resguard.DefaultFactor)
	// Only the two meters the class is about. live_heap is not input-attributable
	// (TestKinCalibrate), and the advisory wall/cpu meters are platform noise that would
	// make the committed file differ per machine it was generated on.
	b.KeepOnly("alloc_bytes", "mallocs")
	b.UseAbsolute("alloc_bytes", "mallocs")
	return b
}

// TestKinDeepNestCalibrate regenerates the committed deep-nesting budget under
// RESGUARD_CALIBRATE=1. The committed file was generated on darwin ("platform":
// "unsupported"); the ceilings are absolute, alloc_bytes and mallocs come from the same
// runtime counters on linux (rig 1125 mallocs against local 1123 on the 64-level seed),
// and the factor-4 headroom covers that gap. Regenerate it on a linux rig if the seeds change.
func TestKinDeepNestCalibrate(t *testing.T) {
	b := deepNestBudget(t)
	for _, m := range []string{"alloc_bytes", "mallocs"} {
		if b.Meters[m].Mode != resguard.ModeAbsolute || b.Meters[m].AbsMax <= 0 {
			t.Fatalf("%s must be calibrated and absolute; meters=%v", m, b.Summary())
		}
	}
	if os.Getenv("RESGUARD_CALIBRATE") == "1" {
		if err := b.WriteJSON(deepNestBudgetPath); err != nil {
			t.Fatalf("write budget: %v", err)
		}
		t.Logf("wrote %s: %s", deepNestBudgetPath, b.Summary())
	}
}

// TestKinDeepNestBudgetSelection pins which schemas get the looser budget: every
// benign and explosion-probe seed that is not a deep-nesting seed keeps the benign
// budget, every deep-nesting seed gets the deep one, and a deep budget still fires on a
// gross spike.
func TestKinDeepNestBudgetSelection(t *testing.T) {
	depthOf := func(schema []byte) int {
		s := parseSchema(schema)
		if s == nil {
			t.Fatalf("schema of %d bytes must decode", len(schema))
		}
		return kinCompositionDepth(s)
	}
	deep := map[string]bool{}
	for _, sd := range kinDeepNestSeeds() {
		deep[string(sd.schema)] = true
		if d := depthOf(sd.schema); d < kinDeepNestMinDepth {
			t.Errorf("deep-nesting seed of %d bytes has depth %d < %d", len(sd.schema), d, kinDeepNestMinDepth)
		}
	}
	for i, sd := range kinSeeds() {
		if deep[string(sd.schema)] {
			continue
		}
		s := parseSchema(sd.schema)
		if s == nil {
			continue
		}
		// nestedAllOf(64) and nestedObject(64) are probes that pass either way; only the
		// small Keyorix-shaped seeds must never be routed to the looser budget.
		if d := kinCompositionDepth(s); i < kinBenignSeedCount && d >= kinDeepNestMinDepth {
			t.Errorf("benign seed %d (depth %d) would use the deep-nesting budget", i, d)
		}
	}
	budgetTarget := func(schema []byte) string {
		s := parseSchema(schema)
		if s == nil {
			t.Fatalf("schema %s must decode", schema)
		}
		b, err := kinBudgetFor(s)
		if err != nil {
			t.Fatalf("budget for %s: %v", schema, err)
		}
		return b.Target
	}
	// Bytes that are not schema levels must not raise the depth: brackets inside enum,
	// default, example, an x- extension or a string add no validation work.
	pad := strings.Repeat("[", 32) + strings.Repeat("]", 32)
	for name, schema := range map[string]string{
		"shallow":       `{"type":"string"}`,
		"enum pad":      `{"type":"string","pattern":"^a+$","enum":[` + pad + `]}`,
		"default pad":   `{"type":"string","default":` + pad + `}`,
		"example pad":   `{"type":"string","example":` + pad + `}`,
		"extension pad": `{"type":"string","pattern":"^a+$","x-pad":` + pad + `}`,
		"string pad":    `{"type":"string","description":"` + pad + `"}`,
	} {
		if got := budgetTarget([]byte(schema)); got != "kin_visitjson" {
			t.Errorf("%s: want the benign budget, got %q", name, got)
		}
	}
	// A real chain below the threshold stays on the benign budget too.
	if got := budgetTarget(nestedComposition("allOf", kinDeepNestMinDepth-1)); got != "kin_visitjson" {
		t.Errorf("%d-level schema: want the benign budget, got %q", kinDeepNestMinDepth-1, got)
	}
	deepB, err := kinBudgetFor(parseSchema(nestedComposition("allOf", 64)))
	if err != nil || deepB.Target != "kin_visitjson_deepnest" {
		t.Fatalf("a 64-level schema must use the deep-nesting budget, got %q (err=%v)", deepB.Target, err)
	}
	// RED half: the deep budget is not a blanket pass.
	gross := resguard.Cost{InputLen: 786, AllocSampled: true, AllocBytes: 1 << 40, Mallocs: 1 << 30}
	fired := false
	deepB.Check(func(string, ...any) { fired = true }, gross)
	if !fired {
		t.Fatal("the deep-nesting budget did not fire on a 1 TiB / 1G-malloc spike")
	}
}

// TestKinDeepNestFailingInstanceWithinBudget is the red/green proof for the oracle
// gap: the same schema and instance that tripped O-KIN-2 (a 64-level allOf chain
// against the number 6, 1123 mallocs against a ceiling of 1070) trips the benign
// budget (RED, the old oracle) and passes the budget the fuzz target now applies
// (GREEN), at every depth up to the harness bound and for allOf and oneOf.
func TestKinDeepNestFailingInstanceWithinBudget(t *testing.T) {
	kinWarm()
	benign, err := resguard.LoadBudget(budgetPath)
	if err != nil {
		t.Fatalf("load benign budget: %v", err)
	}
	measure := func(schema []byte) resguard.Cost {
		s := parseSchema(schema)
		if s == nil {
			t.Fatalf("schema of %d bytes must decode", len(schema))
		}
		var inst any
		_ = json.Unmarshal([]byte(`6`), &inst)
		p := resguard.New(t, resguard.Options{SampleEvery: 1})
		return p.Measure(len(schema)+1, func() { _ = s.VisitJSON(inst) })
	}

	// RED: the 64-level shape exceeds the old (benign) ceiling.
	crasherShape := nestedComposition("allOf", 64)
	oldFired := false
	benign.Check(func(string, ...any) { oldFired = true }, measure(crasherShape))
	if !oldFired {
		t.Fatal("RED premise failed: the 64-level failing-instance shape no longer trips the benign budget")
	}

	// GREEN: every depth and keyword, through the selector the fuzz target uses.
	for _, kw := range []string{"allOf", "oneOf"} {
		for _, n := range []int{16, 32, 64, 128, 256, 512, kinMaxNestLevels} {
			schema := nestedComposition(kw, n)
			b, err := kinBudgetFor(parseSchema(schema))
			if err != nil {
				t.Fatalf("budget for %s x%d: %v", kw, n, err)
			}
			var line string
			b.Check(func(format string, args ...any) { line = fmt.Sprintf(format, args...) }, measure(schema))
			if line != "" {
				t.Errorf("%s x%d (%d bytes) trips %s: %s", kw, n, len(schema), b.Target, line)
			}
		}
	}
}
