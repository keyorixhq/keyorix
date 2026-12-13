package configcompat

import (
	"bytes"
	"errors"
	"io"
	"strings"

	yaml "go.yaml.in/yaml/v4"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/sinkspec"
	"github.com/keyorixhq/keyorix/scripts/fuzzing/configspace"
)

// SinkSpec declares what the config loader accepts at the top level: only the
// keys config.Config can decode, taken from the configspace model (derived from
// the Config struct, never from an error message). The loader decodes strictly,
// so any other top-level key is invalid input and its refusal is expected
// (KFZ-2026-166).
func SinkSpec(m *configspace.Model) sinkspec.Spec {
	known := knownTopLevelKeys(m)
	return sinkspec.Spec{Sink: "config.Load", KnownKey: func(k string) bool { return known[k] }}
}

// canaryOnlyInUnknownKeys reports whether every occurrence of Canary in data sits
// inside the NAME of a top-level key the spec calls unknown, and the loader refused
// data (so naming those keys in the refusal is the required fail-closed behaviour).
// It is judged from the decoded input and the spec only; the verdict text is never
// read, so a refusal that echoes a canary VALUE is not excused: a canary that also
// sits anywhere else (a value, a nested key, a known key) keeps the leak check in
// force, and a document that does not decode excuses nothing.
func canaryOnlyInUnknownKeys(spec sinkspec.Spec, data []byte, refused bool) bool {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	excused := false
	for {
		var doc map[string]any
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return excused
		}
		if err != nil {
			return false
		}
		for k := range doc {
			if !strings.Contains(k, Canary) {
				continue
			}
			if o, _ := spec.Classify(sinkspec.Input{Keys: []string{k}}, refused); o != sinkspec.ExpectedRejection {
				return false
			}
			delete(doc, k)
			excused = true
		}
		rest, err := yaml.Marshal(doc)
		if err != nil || strings.Contains(string(rest), Canary) {
			return false
		}
	}
}

// CheckI1RobustSpec is CheckI1Robust with the key-echo excuse also derived from
// the sink spec: the regex mask in leaksCanary still applies unchanged, and a
// canary leak the mask cannot see (a key the regex stops inside, e.g. one holding
// ';') is excused only when canaryOnlyInUnknownKeys holds. Panic and determinism
// checks are identical to CheckI1Robust.
//
// What it does not verify: that the refusal NAMES the key (CheckI1Named does),
// or a canary reachable only through ${VAR} expansion.
func CheckI1RobustSpec(spec sinkspec.Spec, load LoadFunc, data []byte) []Finding {
	var out []Finding
	r1 := load(data)
	if r1.Panicked {
		return append(out, Finding{"I1", "Load/Validate panicked", "", trunc(r1.Verdict)})
	}
	if leaksCanary(r1.Verdict) && !canaryOnlyInUnknownKeys(spec, data, isRefusal(r1.Verdict)) {
		out = append(out, Finding{"I1", "canary secret value leaked in error", "", trunc(r1.Verdict)})
	}
	r2 := load(data)
	if r2.Verdict != r1.Verdict {
		out = append(out, Finding{"I1", "non-deterministic verdict", "", trunc(r1.Verdict) + " vs " + trunc(r2.Verdict)})
	}
	return out
}
