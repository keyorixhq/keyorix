package sdkdiff

import (
	"strings"
	"testing"
)

func TestRawNondeterminismIsAProblem(t *testing.T) {
	ref := obsWith("raw", WireReq{Method: "POST", Path: "/api/v1/secrets", Body: `{"name":"a"}`})
	control := obsWith("raw", WireReq{Method: "POST", Path: "/api/v1/secrets", Body: `{"name":"a"}`})
	if p := (outcome{RawNondeterminism: diff(ref, control)}).Problems(); len(p) != 0 {
		t.Fatalf("identical raw runs reported: %v", p)
	}
	control.State = "other"
	o := outcome{RawNondeterminism: diff(ref, control)}
	if p := o.Problems(); len(p) != 1 || !strings.Contains(p[0], "final-state") {
		t.Fatalf("a raw run that differs from its control must be a problem, got %v", p)
	}
	// an ARTEFACT finding from an SDK leg is not, but raw noise always is
	o = outcome{Findings: []Finding{{Class: Artefact, Kind: "audit"}}}
	if p := o.Problems(); len(p) != 0 {
		t.Fatalf("an ARTEFACT SDK finding must not fail the target: %v", p)
	}
}

func TestNormaliseKeepsReadScope(t *testing.T) {
	n := Normalise(RawReq{Method: "GET", Path: "/api/v1/secrets", Query: "page=2&page_size=100&environment_id=7&project_id=3&name=x"})
	if n.Query != "environment_id=7&project_id=3" {
		t.Fatalf("GET query should keep the scope and drop paging and lookups, got %q", n.Query)
	}
	a := Normalise(RawReq{Method: "GET", Path: "/api/v1/secrets", Query: "project_id=3&environment_id=7"})
	b := Normalise(RawReq{Method: "GET", Path: "/api/v1/secrets", Query: "project_id=3&dropped_env=7"})
	if a.Query == b.Query {
		t.Fatalf("a list that lost its environment filter must normalise differently: %q", b.Query)
	}
}

func TestCompareReadResults(t *testing.T) {
	step := func(sha string, n int) Observation {
		return Observation{Steps: []StepObs{{Op: "getSecret", Class: "ok", Status: 200, ValueSha: sha, Count: n}}, State: "s"}
	}
	ref := step("aaaaaaaaaaaa", 0)
	ref.Leg = "raw"
	same, bad, badCount := step("aaaaaaaaaaaa", 0), step("bbbbbbbbbbbb", 0), step("aaaaaaaaaaaa", 3)
	same.Leg, bad.Leg, badCount.Leg = "go", "go", "go"
	if fs := Compare(ref, same, ref); len(fs) != 0 {
		t.Fatalf("equal read results reported: %v", fs)
	}
	for name, o := range map[string]Observation{"value": bad, "count": badCount} {
		fs := Compare(ref, o, ref)
		if len(fs) != 1 || fs[0].Class != SDKDiverges || fs[0].Kind != "read-result" {
			t.Errorf("differing %s must be SDK-DIVERGES/read-result, got %v", name, fs)
		}
	}
}
