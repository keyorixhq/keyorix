package cmd

// compliance_force_hostile_fuzz_test.go -- HARN-2: FuzzCLIComplianceForceHostile.
//
// Guards the --force overwrite contract of #5605 (production fix: securefiles.ReplaceFile,
// checkCSVDownload, checkJSONDownload, export refusing an empty pack) against a hostile
// backend. The harness is internal/fuzzutil/hostile (rules: internal/fuzzutil/hostile/RULES.md),
// imported directly: the cli module already resolves the root module through
// `replace github.com/keyorixhq/keyorix => ../` and Go's internal rule admits the import
// because the cli module path is rooted at the root module path. It is used from this
// _test.go file only, so it never enters the shipped binary (same pattern as
// hostile_server_fuzz_test.go, which imports internal/fuzzutil/resguard).
//
// Per input: the REAL command (compliance export, compliance controls --csv, crypto
// inventory --format cbom) runs with --force over a pre-existing sentinel output file (and
// sentinel .sig for export) against one hostile route. Oracles:
//
//   O5 FILE EFFECT, not exit code. The sentinel bytes change ONLY when the response the
//      command consumed was a complete 200 (hostile.Delivery: framing, gzip, status, no
//      redirect) whose body an independent STRICT decoder (below) accepts, and then the
//      file holds exactly what the strict decoder extracts. Every other program leaves the
//      sentinel(s) byte-identical, leaves no temp file behind, and the command returns an
//      error. A success with an unchanged file is also a violation (silent no-op).
//   O6 LIVENESS. The pristine program must replace the file with the expected bytes
//      (otherwise the target is invalid and reports HARNESS), per route.
//   O1/O2/O3/O4/O7/O8/O9 come from the hostile harness (see below for the O2 limit).
//
// Strict decoders (written from the server's documented wire format, not from the CLI):
//   export: {"data":{"filename":str,"data_b64":str,"signature":str,"signed":bool}}, keys
//           matched like encoding/json (exact, else case-insensitive); data_b64 std-base64 of a NON-EMPTY pack; a signed
//           pack carries a non-empty signature and filename.
//   CSV:    non-empty, parses completely with encoding/csv (variable field count), first
//           record has >=2 fields and does not start with '<'.
//   CBOM:   a JSON object with bomFormat == "CycloneDX" and a non-empty string specVersion.
//
// What this does NOT verify:
//   - Content-Type handling: Served does not record the response Content-Type, so the
//     strict decoders are body-only. A CLI refusal because of an HTML Content-Type over an
//     otherwise valid body is the allowed (fail-closed) direction and is not asserted.
//   - Truncation at the source: a body cut at a row boundary or inside a CSV row after the
//     header is indistinguishable from a short result set; both sides accept it.
//   - O2 for the CLI: the commands run with context.Background() and the production 60 s
//     client timeout, so a hang/slow-drip/partial-headers fault cannot be bounded by the
//     harness deadline. Those three faults are removed from the programs (see
//     hostileNoHang); hang behaviour of the commands is NOT covered here.
//   - The crypto inventory --format json path, and the non-force (O_EXCL) path.
//   - A stale detached .sig left beside a new UNSIGNED pack (the CLI writes no .sig when
//     signed=false; the harness does not police the old one).
//   - That a well-formed but WRONG pack/CSV/CBOM (valid shape, attacker-chosen content) is
//     refused; the strict decoders check shape only.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
)

const (
	hfRouteExport = iota
	hfRouteCSV
	hfRouteCBOM
	hfRoutes
)

var hfRouteNames = [hfRoutes]string{"export", "controls-csv", "crypto-cbom"}

const (
	hfPack     = "{\"posture\":{}}\n"
	hfCSV      = "id,name,area\nc1,mfa,identity\n"
	hfCBOM     = `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[]}`
	hfSentinel = "SENTINEL-EXISTING-EVIDENCE\n"
)

func hfExportBody() []byte {
	return fmt.Appendf(nil, `{"data":{"filename":"e.json","data_b64":"%s","signature":"sig123","signed":true}}`,
		base64.StdEncoding.EncodeToString([]byte(hfPack)))
}

// hostileNoHang drops the three faults that wait for the client (hang, slow-drip,
// partial-headers-hang; 1-based indices 4, 5, 9 into the harness fault table): the
// commands under test ignore the harness deadline (context.Background()).
func hostileNoHang(p hostile.Program) hostile.Program {
	switch p.Fault {
	case 4, 5, 9:
		p.Fault = 0
	}
	return p
}

// hfKey looks a member up by name, exact match first, then ASCII case-insensitively: Go's
// encoding/json (what the server and the CLI both use) matches member names that way, so a
// program that renames a key to another case is EXPECTED-DIFFERENCE, not a finding
// (reading taken from the first fuzz burst: input shape "data" -> "DATA").
func hfKey(m map[string]json.RawMessage, k string) (json.RawMessage, bool) {
	if v, ok := m[k]; ok {
		return v, true
	}
	for name, v := range m {
		if strings.EqualFold(name, k) {
			return v, true
		}
	}
	return nil, false
}

func hfStrictExport(b []byte) (pack []byte, sig string, signed, ok bool) {
	var top map[string]json.RawMessage
	if json.Unmarshal(b, &top) != nil {
		return nil, "", false, false
	}
	var d map[string]json.RawMessage
	if raw, has := hfKey(top, "data"); !has || json.Unmarshal(raw, &d) != nil || d == nil {
		return nil, "", false, false
	}
	str := func(k string) (string, bool) {
		var s string
		raw, has := hfKey(d, k)
		return s, has && json.Unmarshal(raw, &s) == nil
	}
	b64, ok1 := str("data_b64")
	fn, ok2 := str("filename")
	sg, ok3 := str("signature")
	var sgn bool
	rawSigned, hasSigned := hfKey(d, "signed")
	// An absent "signed" member reads as false (EXPECTED-DIFFERENCE, from the second fuzz
	// burst: member deleted); a present non-boolean is rejected (the CLI errors too).
	if hasSigned && json.Unmarshal(rawSigned, &sgn) != nil {
		return nil, "", false, false
	}
	if !ok1 {
		return nil, "", false, false
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) == 0 {
		return nil, "", false, false
	}
	if sgn {
		if !ok2 || !ok3 || fn == "" || sg == "" {
			return nil, "", false, false
		}
		return raw, fn + "\n" + sg + "\n", true, true
	}
	return raw, "", false, true
}

func hfStrictCSV(b []byte) bool {
	if len(bytes.TrimSpace(b)) == 0 {
		return false
	}
	r := csv.NewReader(bytes.NewReader(b))
	r.FieldsPerRecord = -1
	recs, err := r.ReadAll()
	if err != nil || len(recs) == 0 || len(recs[0]) < 2 {
		return false
	}
	return !strings.HasPrefix(strings.TrimSpace(recs[0][0]), "<")
}

func mustKey(m map[string]json.RawMessage, k string) json.RawMessage { v, _ := hfKey(m, k); return v }

func hfStrictCBOM(b []byte) bool {
	var m map[string]json.RawMessage
	if json.Unmarshal(b, &m) != nil || m == nil {
		return false
	}
	var bf, sv string
	return json.Unmarshal(mustKey(m, "bomFormat"), &bf) == nil && bf == "CycloneDX" &&
		json.Unmarshal(mustKey(m, "specVersion"), &sv) == nil && sv != ""
}

// hfStrictAccepts: does the strict decoder accept the delivered body for this route?
func hfStrictAccepts(route int, seen []byte) bool {
	switch route {
	case hfRouteExport:
		_, _, _, ok := hfStrictExport(seen)
		return ok
	case hfRouteCSV:
		return hfStrictCSV(seen)
	default:
		return hfStrictCBOM(seen)
	}
}

// hfRun runs the command for route over sentinel files in dir with --force.
func hfRun(route int, out string) error {
	devnull, derr := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if derr == nil {
		so, se := os.Stdout, os.Stderr
		os.Stdout, os.Stderr = devnull, devnull
		defer func() { os.Stdout, os.Stderr = so, se; _ = devnull.Close() }()
	}
	switch route {
	case hfRouteExport:
		complianceExportOutput, complianceExportForce = out, true
		defer func() { complianceExportOutput, complianceExportForce = "", false }()
		return complianceExportCmd.RunE(complianceExportCmd, nil)
	case hfRouteCSV:
		complianceControlsCSV, complianceControlsOutput, complianceControlsForce = true, out, true
		defer func() { complianceControlsCSV, complianceControlsOutput, complianceControlsForce = false, "", false }()
		return complianceControlsCmd.RunE(complianceControlsCmd, nil)
	default:
		cryptoInventoryFormat, cryptoInventoryOutput, cryptoInventoryForce = "cbom", out, true
		defer func() { cryptoInventoryFormat, cryptoInventoryOutput, cryptoInventoryForce = "table", "", false }()
		return cryptoInventoryCmd.RunE(cryptoInventoryCmd, nil)
	}
}

func hfRead(p string) (string, bool) {
	b, err := os.ReadFile(p)
	return string(b), err == nil
}

// runForceHostile runs one program and applies the oracles; the caller calls Finish
// (fuzz) or hostile.RequireKnownReproduces (reproducer).
func runForceHostile(t testing.TB, p hostile.Program, known []hostile.Known) *hostile.Harness {
	route := p.Route % hfRoutes
	p = hostileNoHang(p)
	paths := [hfRoutes]string{"/api/v1/compliance/evidence", "/api/v1/compliance/controls.csv", "/api/v1/compliance/crypto-inventory"}
	cts := [hfRoutes]string{"application/json", "text/csv; charset=utf-8", "application/vnd.cyclonedx+json; version=1.6"}
	bodies := [hfRoutes][]byte{hfExportBody(), []byte(hfCSV), []byte(hfCBOM)}

	h := hostile.New(hostile.Config{
		// One route; the program's route index is used as the command selector (above).
		Routes: []hostile.Route{{
			Name: "api", Method: "GET", Prefix: "/api/v1/",
			Pass: func(r *http.Request) (hostile.Resp, bool) {
				if r.URL.Path == "/api/v1/version" { // skew preamble: pristine, never mutated
					return hostile.Resp{Status: 404, CT: "application/json", Body: []byte(`{}`)}, true
				}
				return hostile.Resp{}, false
			},
			Valid: func(_ int, r *http.Request) hostile.Resp {
				if r.URL.Path != paths[route] {
					return hostile.Resp{Status: 404, CT: "application/json", Body: []byte(`{}`)}
				}
				return hostile.Resp{Status: 200, CT: cts[route], Body: bodies[route]}
			},
		}},
		Program: p, RequestCeiling: 6, Known: known,
	})
	t.Setenv("KEYORIX_SERVER", h.URL())
	t.Setenv("KEYORIX_TOKEN", "hostile-token-hf")

	dir := t.TempDir()
	out := filepath.Join(dir, "artifact")
	for _, f := range []string{out, out + ".sig"} {
		if err := os.WriteFile(f, []byte(hfSentinel), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var cmdErr error
	h.Run(hfRouteNames[route], func(context.Context) error { cmdErr = hfRun(route, out); return cmdErr }) //nolint:errcheck // cmdErr captured

	got, readable := hfRead(out)
	gotSig, _ := hfRead(out + ".sig")
	changed := !readable || got != hfSentinel
	sigChanged := gotSig != hfSentinel
	if left, _ := filepath.Glob(filepath.Join(dir, ".*tmp*")); len(left) != 0 {
		h.Violate("O5/temp-left: %d temp file(s) left beside the output", len(left))
	}

	seen, kind := h.Delivery("api", func(b []byte) bool { return hfStrictAccepts(route, b) }, 200)

	switch {
	case cmdErr != nil:
		if changed || sigChanged {
			h.Violate("O5/error-but-modified: command failed (%v) yet the output (changed=%v) or .sig (changed=%v) was modified", cmdErr, changed, sigChanged)
		}
	case !changed:
		h.Violate("O5/success-without-effect: command reported success but the output file is byte-identical to the sentinel")
	default:
		// Success + changed file: the delivered response must have been whole, 200, and
		// accepted by the strict decoder, and the file must hold exactly its content.
		if kind != "" {
			h.Violate("O5/replaced-on-%s: file replaced from a response that was not a complete accepted 200", kind)
			break
		}
		if hostile.HasDuplicateKeys(seen) {
			break // RULES.md amendment 2: no single reading of the value (duplicate member names)
		}
		if !hfStrictAccepts(route, seen) {
			h.Violate("O5/replaced-with-implausible-body: file replaced from a 200 body the strict decoder rejects (len=%d)", len(seen))
			break
		}
		want := string(seen)
		if route == hfRouteExport {
			pack, sig, signed, _ := hfStrictExport(seen)
			want = string(pack)
			if signed && gotSig != sig {
				h.Violate("O5/sig-mismatch: signature file does not hold filename+signature of the delivered pack")
			}
		}
		if got != want {
			h.Violate("O5/file-not-delivered-content: file holds %d bytes, strict decoder extracts %d", len(got), len(want))
		}
	}
	// O6: a pristine response must replace the file with the expected bytes.
	if p.Pristine() {
		want := string(bodies[route])
		if route == hfRouteExport {
			want = hfPack
		}
		if cmdErr != nil || got != want {
			h.Violate("HARNESS O6 liveness: pristine program on %s did not replace the file (err=%v)", hfRouteNames[route], cmdErr)
		}
	}
	return h
}

func FuzzCLIComplianceForceHostile(f *testing.F) {
	f.Add([]byte{}) // pristine export (O6)
	for _, p := range []hostile.Program{
		{Route: hfRouteCSV}, {Route: hfRouteCBOM}, // pristine control per route
		{Status: 10}, {Status: 16}, {Status: 6}, {Status: 2}, {Status: 4},
		{Trunc: 1}, {Trunc: 20}, {Frame: 1}, {Frame: 3}, {Fault: 2}, {Fault: 3}, {Fault: 6}, {Enc: 3}, {Redir: 2},
		{Ops: []hostile.Op{{Code: 0, A: 4}}}, {Ops: []hostile.Op{{Code: 1, A: 4}}}, {Ops: []hostile.Op{{Code: 2, A: 4, B: 1}}},
		{Ops: []hostile.Op{{Code: 11, A: 2}}}, {Ops: []hostile.Op{{Code: 11, A: 4}}},
		{Route: hfRouteCSV, Trunc: 1}, {Route: hfRouteCSV, Trunc: 3}, {Route: hfRouteCSV, Status: 10}, {Route: hfRouteCSV, CT: 3}, {Route: hfRouteCSV, Frame: 1},
		{Route: hfRouteCBOM, Trunc: 1}, {Route: hfRouteCBOM, Trunc: 20}, {Route: hfRouteCBOM, Status: 10}, {Route: hfRouteCBOM, Ops: []hostile.Op{{Code: 1, A: 1}}},
		{Route: hfRouteCBOM, Ops: []hostile.Op{{Code: 0, A: 1}}}, {Route: hfRouteCBOM, Ops: []hostile.Op{{Code: 11, A: 1}}},
	} {
		f.Add(hostile.Encode(p))
	}
	f.Fuzz(func(t *testing.T, prog []byte) {
		h := runForceHostile(t, hostile.Decode(prog), forceHostileKnown)
		defer h.Close()
		h.Finish(t.Fatalf)
	})
}

// forceHostileKnown lists this target's triaged, still-open findings.
//
// HK-CBOM-SHAPE (class HARDENING, not the #5605 truncation defect): under --force,
// `crypto inventory --format cbom` replaces the output with ANY 200 body that is a valid
// JSON object (checkJSONDownload is deliberately conservative: non-empty, not HTML, valid
// JSON, top level `{`), including `{}` or an object without bomFormat. The strict CBOM
// decoder here wants bomFormat == "CycloneDX". Tracked in #5621. Narrowed to the CBOM
// route, the replaced-with-implausible-body class, and a delivered body that is a valid
// JSON object (what checkJSONDownload accepts): an empty or truncated body that replaces the
// file is the #5605 defect and must stay visible. The reproducer below goes red once the CLI
// checks the CBOM marker, which is the signal to delete the entry.
var forceHostileKnown = []hostile.Known{{
	ID: "HK-CBOM-SHAPE", Class: "HARDENING",
	Prefix: "O5/replaced-with-implausible-body",
	When: func(h *hostile.Harness) bool {
		if h.Program().Route%hfRoutes != hfRouteCBOM {
			return false
		}
		recs := h.Served("api")
		if len(recs) == 0 {
			return false
		}
		b := bytes.TrimSpace(recs[len(recs)-1].Seen)
		return len(b) > 0 && b[0] == '{' && json.Valid(b) // only the documented gap: a JSON object without the CBOM marker
	},
	Repro:  hostile.Program{Route: hfRouteCBOM, Ops: []hostile.Op{{Code: 1, A: 1}}},
}, {
	// HK-HARNESS-CLSHORT (class ARTIFACT): enc=br-label (an unknown Content-Encoding label on
	// raw bytes, which net/http passes through undecoded) combined with frame=cl-too-short
	// (a Content-Length shorter than the body). The harness models that exchange as
	// Complete=false, Seen=nil (the same branch as a truncated gzip stream), but for an
	// undecoded label the client reads a self-consistent, shorter body with no error, so
	// the CLI replaces the file from a header-intact CSV prefix. Minimised (3 runs) to
	// {Enc: 4, Frame: 3} on the CSV route. Not a CLI defect: a short body with a matching
	// Content-Length is undetectable. Harness issue: #5625 (hostile server.go:157-165).
	ID: "HK-HARNESS-CLSHORT", Class: "ARTIFACT",
	Prefix: "O5/replaced-on-bad",
	When: func(h *hostile.Harness) bool {
		p := h.Program()
		return p.Enc == 4 && p.Frame == 3
	},
	Repro: hostile.Program{Route: hfRouteCSV, Enc: 4, Frame: 3},
}}

func TestForceHostile_KnownFindingsReproduce(t *testing.T) {
	for _, k := range forceHostileKnown {
		h := runForceHostile(t, k.Repro, nil) // no Known: the violation must surface
		hostile.RequireKnownReproduces(t, k, h)
		h.Close()
	}
}
