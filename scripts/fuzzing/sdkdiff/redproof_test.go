package sdkdiff

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// copyGoSDK copies the SDK's non-test Go sources and go.mod into a fresh
// directory and applies mutate to keyorix.go. The checkout itself is read-only.
func copyGoSDK(t *testing.T, src string, mutate func(string) string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "go")
	if err := os.MkdirAll(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"go.mod", "keyorix.go"} {
		b, err := os.ReadFile(filepath.Join(src, f))
		if err != nil {
			t.Fatal(err)
		}
		if f == "keyorix.go" {
			b = []byte(mutate(string(b)))
		}
		if err := os.WriteFile(filepath.Join(dst, f), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dst
}

// The comparator must report a planted field rename in the Go SDK, and must
// report nothing for the unmodified copy. This is the proof that a clean survey
// means "no difference" and not "nothing compared".
func TestPlantedFieldRenameIsReported(t *testing.T) {
	sdks := findSDKs()
	if sdks == "" {
		t.Skip("no keyorix-sdks checkout (set SDKDIFF_SDKS_DIR): the planted-difference check needs the Go SDK sources")
	}
	src := filepath.Join(sdks, "go")
	spec := loadSpec(t)
	raw, _ := allLegs(t)
	seq, err := Generate(spec, Params{Flow: 0, Updates: 1})
	if err != nil {
		t.Fatal(err)
	}

	plain := goLeg(t, copyGoSDK(t, src, func(s string) string { return s }))
	planted := goLeg(t, copyGoSDK(t, src, func(s string) string {
		const tag = "`json:\"environment_id\"`"
		if !strings.Contains(s, tag) {
			t.Fatalf("the Go SDK no longer carries the %s tag this check renames; update the check", tag)
		}
		return strings.Replace(s, tag, "`json:\"env_id\"`", 1)
	}))

	ref, control := runSequence(t, spec, seq, raw), runSequence(t, spec, seq, raw)
	if fs := Compare(ref, runSequence(t, spec, seq, plain), control); len(fs) != 0 {
		t.Fatalf("unmodified copy of the Go SDK differs from raw: %v", fs)
	}
	fs := Compare(ref, runSequence(t, spec, seq, planted), control)
	var hit bool
	for _, f := range fs {
		if f.Class == SDKDiverges && f.Kind == "wire-request" && f.Step == 0 && strings.Contains(f.Detail, "environment_id") {
			hit = true
		}
	}
	if !hit {
		t.Fatalf("planted rename of environment_id was not reported as SDK-DIVERGES on the create request; findings: %v", fs)
	}
}

// ---- unit tests of the pure logic ----------------------------------------

func TestNormaliseMasksIDsAndHeaders(t *testing.T) {
	a := Normalise(RawReq{Method: "PUT", Path: "/api/v1/secrets/17", Query: "b=2&a=1", Body: []byte(`{"value":"x","environment_id":5}`),
		Header: map[string][]string{"Content-Type": {"application/json"}, "Accept": {"*/*"}, "Authorization": {"Bearer"}}})
	b := Normalise(RawReq{Method: "PUT", Path: "/api/v1/secrets/203", Query: "a=1&b=2", Body: []byte(`{ "environment_id": 99, "value": "x" }`),
		Header: map[string][]string{"Content-Type": {"application/json"}, "Authorization": {"Bearer"}}})
	a.Status, b.Status = 0, 0
	if a != b {
		t.Fatalf("equivalent requests normalise differently:\n%+v\n%+v", a, b)
	}
	c := Normalise(RawReq{Method: "PUT", Path: "/api/v1/secrets/17", Body: []byte(`{"value":"y","environment_id":5}`), Header: map[string][]string{"Authorization": {"Bearer"}}})
	if c.Body == a.Body {
		t.Fatal("different values must not normalise equal")
	}
	d := Normalise(RawReq{Method: "GET", Path: "/api/v1/secrets", Query: "page=1&page_size=100&include_value=true"})
	if d.Query != "include_value=true" {
		t.Fatalf("GET query should reduce to include_value, got %q", d.Query)
	}
}

func TestNormaliseNeverKeepsTheToken(t *testing.T) {
	n := Normalise(RawReq{Method: "GET", Path: "/x", Header: map[string][]string{"Authorization": {"Bearer super-secret-token"}}})
	if strings.Contains(n.Header, "super-secret-token") {
		t.Fatalf("token survived normalisation: %q", n.Header)
	}
}

func obsWith(leg string, m ...WireReq) Observation {
	st := StepObs{Op: "createSecret", Class: "ok", Status: 201, Mutating: m}
	if len(m) > 0 {
		st.Final = m[len(m)-1]
	}
	return Observation{Leg: leg, Steps: []StepObs{st}, State: "s"}
}

func TestCompareClasses(t *testing.T) {
	w := WireReq{Method: "POST", Path: "/api/v1/secrets", Body: `{"name":"a"}`, Header: "authorization=bearer"}
	w2 := w
	w2.Body = `{"name":"b"}`
	ref := obsWith("raw", w)

	if fs := Compare(ref, obsWith("go", w), obsWith("raw", w)); len(fs) != 0 {
		t.Fatalf("identical legs reported: %v", fs)
	}
	fs := Compare(ref, obsWith("go", w2), obsWith("raw", w))
	if len(fs) == 0 || fs[0].Class != SDKDiverges || fs[0].Kind != "wire-request" {
		t.Fatalf("body difference should be SDK-DIVERGES/wire-request, got %v", fs)
	}
	// the same difference also present between ref and control is noise
	for _, f := range Compare(ref, obsWith("go", w2), obsWith("raw", w2)) {
		if f.Class != Artefact {
			t.Fatalf("difference also seen in the control must be ARTEFACT, got %v", f)
		}
	}
	// identical requests, different outcome: the server's doing
	srv := obsWith("go", w)
	srv.Steps[0].Final.Status, srv.Steps[0].Status, srv.Steps[0].Class = 409, 409, "conflict"
	srv.Steps[0].Mutating = []WireReq{srv.Steps[0].Final}
	srv.Steps[0].Mutating[0].Status = 409
	ref2 := obsWith("raw", w)
	ref2.Steps[0].Final.Status, ref2.Steps[0].Mutating[0].Status = 201, 201
	got := Compare(ref2, srv, obsWith("raw", w))
	var server bool
	for _, f := range got {
		if f.Class == ServerDiverges && f.Kind == "status" {
			server = true
		}
	}
	if !server {
		t.Fatalf("same request with another status should be SERVER-DIVERGES/status, got %v", got)
	}
	// a skipped leg compares to nothing
	if fs := Compare(ref, Observation{Leg: "java", Skipped: "no runtime"}, ref); fs != nil {
		t.Fatalf("skipped leg produced findings: %v", fs)
	}
}

func TestCompareSDKRefusalWithSameClassIsNotADifference(t *testing.T) {
	ref := Observation{Leg: "raw", State: "s", Audit: []string{"secret.read/ok=false/secret=false/user"}, Steps: []StepObs{{
		Op: "updateSecret", Class: "not_found", Status: 404,
		Mutating: []WireReq{{Method: "PUT", Path: "/api/v1/secrets/{n}", Status: 404}},
		Final:    WireReq{Method: "PUT", Path: "/api/v1/secrets/{n}", Status: 404}}}}
	leg := Observation{Leg: "go", State: "s", Steps: []StepObs{{Op: "updateSecret", Class: "not_found"}}}
	if fs := Compare(ref, leg, ref); len(fs) != 0 {
		t.Fatalf("matching refusal reported: %v", fs)
	}
	leg.Steps[0].Class = "other"
	if fs := Compare(ref, leg, ref); len(fs) == 0 {
		t.Fatal("a different outcome class must be reported")
	}
}

func TestFromBytesIsTotal(t *testing.T) {
	spec := loadSpec(t)
	for _, b := range [][]byte{nil, {0}, {255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255}, []byte("any bytes at all, longer than the parameter list")} {
		if _, err := Generate(spec, FromBytes(b)); err != nil {
			t.Fatalf("FromBytes(%x): %v", b, err)
		}
	}
}
