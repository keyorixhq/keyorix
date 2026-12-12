package configcompat

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/sinkspec"
)

// KFZ-2026-166: a canary typed as an unknown top-level key name is invalid input for the
// strict loader, which names it by design. A key holding a line break defeats the regex mask (it stops
// at the newline), so only the spec-derived excuse keeps this off the leak list.
func TestCheckI1RobustSpec_UnknownKeyEchoIsExpectedRejection(t *testing.T) {
	m, env := mustModel(t), newEnv(t)
	spec := SinkSpec(m)
	doc := []byte("\"" + Canary + "\\nx\": 1\n")
	if r := env.Load(doc); !isRefusal(r.Verdict) || !leaksCanary(r.Verdict) {
		t.Fatalf("premise: want a refusal the regex mask cannot excuse, got %q", r.Verdict)
	}
	if f := CheckI1Robust(env.Load, doc); len(f) == 0 {
		t.Fatal("premise: the regex-only oracle was expected to flag this shape (the old false positive)")
	}
	if f := CheckI1RobustSpec(spec, env.Load, doc); len(f) != 0 {
		t.Fatalf("unknown top-level key echo flagged: %v", f)
	}
	// plain key and the spaced shape of the original record stay clean
	for _, d := range []string{Canary + ": 1\n", Canary + " 000000000: 00\n"} {
		if f := CheckI1RobustSpec(spec, env.Load, []byte(d)); len(f) != 0 {
			t.Fatalf("flagged: %v", f)
		}
	}
}

// The excuse never reaches a canary that is also a VALUE, a known key's content, or an
// accepted input; a loader that leaks it still gets flagged.
func TestCheckI1RobustSpec_DoesNotExcuseOtherCanaryPlacements(t *testing.T) {
	m, env := mustModel(t), newEnv(t)
	spec := SinkSpec(m)
	leaky := func(data []byte) LoadResult { return LoadResult{Verdict: "load: bad value " + Canary} }
	cases := map[string][]byte{
		"canary as value under a known key":          []byte("server:\n  http:\n    metrics_token: " + Canary + "\n"),
		"unknown key AND canary value elsewhere":     []byte("\"" + Canary + "\\nx\": 1\nserver:\n  http:\n    metrics_token: " + Canary + "\n"),
		"undecodable document":                       []byte("a: [\n" + Canary),
		"canary key that is a KNOWN key's lookalike": []byte("storage:\n  " + Canary + ": 1\n"),
	}
	for name, d := range cases {
		if f := CheckI1RobustSpec(spec, leaky, d); len(f) == 0 {
			t.Errorf("%s: leaking loader not flagged", name)
		}
	}
	// accepted input: spec has nothing to excuse
	acc := func([]byte) LoadResult { return LoadResult{} }
	if f := CheckI1RobustSpec(spec, acc, []byte(Canary+": 1\n")); len(f) != 0 {
		t.Errorf("accepted input produced %v", f)
	}
	_ = env
}

// Direction 2: an invalid (unknown-key) input the loader ACCEPTED is not excused by the spec.
func TestSinkSpec_UnknownTopLevelKeyAcceptedIsAFinding(t *testing.T) {
	m := mustModel(t)
	spec := SinkSpec(m)
	if o, _ := spec.Classify(sinkInput(Canary+"zz"), false); !o.IsFinding() {
		t.Fatalf("accepted unknown key not a finding: %v", o)
	}
	if o, _ := spec.Classify(sinkInput("storage"), true); !o.IsFinding() {
		t.Fatalf("rejected known key not a finding: %v", o)
	}
}

func sinkInput(key string) sinkspec.Input { return sinkspec.Input{Keys: []string{key}} }

// The excuse follows the declared spec: if the spec says the key IS known, the refusal of a
// canary-named key is a finding (valid input rejected), never excused.
func TestCheckI1RobustSpec_ExcuseFollowsTheSpec(t *testing.T) {
	env := newEnv(t)
	doc := []byte("\"" + Canary + "\\nx\": 1\n")
	allKnown := sinkspec.Spec{Sink: "config.Load", KnownKey: func(string) bool { return true }}
	if f := CheckI1RobustSpec(allKnown, env.Load, doc); len(f) == 0 {
		t.Fatal("a key the spec calls valid was excused")
	}
}
