package cmd

// machine_token_hostile_fuzz_test.go: FuzzMachineTokenHostileServer is the
// hostile-backend record-and-mutate target (rules:
// internal/fuzzutil/hostile/RULES.md) for the `keyorix machine token` commands
// issue (with --output-file), revoke and list.
//
// The decision under test is a LOCAL EFFECT, not an exit code: `issue
// --output-file` creates the token file before the server is asked, tells the
// operator "it will not be shown again" and leaves a file behind. That file may
// hold a token only when the answer was a complete 201 whose body a strict
// decoder reads as a token response. Any other program must remove the file and
// return an error (fixed: INV-CLI-machine-token-file-holds-token; the two former
// Known entries HK-MT-ISSUE-201-WITHOUT-TOKEN[-BODY] were deleted with the fix;
// one HARDENING Known entry is open, HK-MT-ISSUE-EXPIRES-AT-ECHO). The credentials file must be byte-identical after every
// command, whatever the server says.
//
// READING (stated because the task text and the code differ):
//   - The three commands never write the credentials file and never overwrite an
//     existing token file (--output-file refuses an existing path), so "an existing
//     stored token changes" cannot happen through this flow; the oracle checks
//     the credentials bytes (always unchanged) and the new output file (present
//     with the exact token iff a strict 201) instead.
//   - Issue is documented as 201 (server/http/handlers/openapi.yaml). The strict
//     decoder is written from that document: data.token (non-empty, no whitespace
//     or control characters: it is a bearer token), data.id (integer) and
//     data.prefix (string, optional). Revoke and list have no local effect and the CLI
//     deliberately accepts any 2xx for revoke (it never reads the body) and 200
//     plus a JSON object or null for list, so those two are judged on delivery only (a
//     complete, accepted-status, error-free exchange), not on a body schema. The
//     project and identity lookups both need the one expected entry.
//   - The CLI has no rotate command; create/rotate of the task text maps to issue.
//
// What this target does NOT verify: the request the CLI sends; the exit code
// number (only that an error is returned); the hang oracle for faults that never
// answer (the CLI's round trip has its own 60 s timeout and takes no caller
// context, so programs with the `hang`, `partial-headers-hang` and `slow-drip` faults are
// folded into the pristine fault); TLS; the interactive revoke prompt (--force);
// the table and JSON output of list beyond "an error or a decoded array".

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/keyorixhq/keyorix/cli/internal/credstore"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
)

const (
	hostileMTToken     = "kx-hostile-mt-bearer-3b7e"    // the credential the CLI sends
	hostileMTIssued    = "kx_machine_hostile_issued_91" // the pristine raw token
	hostileMTCmdIssue  = 0
	hostileMTCmdRevoke = 1
	hostileMTCmdList   = 2
)

func hostileMTJSON(status int, body string) hostile.Resp {
	return hostile.Resp{Status: status, CT: "application/json", Body: []byte(body)}
}

// hostileMTRoutes order is part of the seeds: 0 projects, 1 identities,
// 2 issue, 3 list, 4 revoke.
func hostileMTRouteSet() []hostile.Route {
	return []hostile.Route{
		{Name: "projects", Method: "GET", Prefix: "/api/v1/projects", Valid: func(int, *http.Request) hostile.Resp {
			return hostileMTJSON(200, `{"data":{"projects":[{"id":3,"name":"infra"}]}}`)
		}},
		{Name: "identities", Method: "GET", Prefix: "/api/v1/projects/3/machine-identities", Valid: func(int, *http.Request) hostile.Resp {
			return hostileMTJSON(200, `{"data":{"machine_identities":[{"id":11,"name":"ci-runner","identity_type":"ci","state":"active"}]}}`)
		}},
		{Name: "issue", Method: "POST", Prefix: "/api/v1/projects/3/machine-identities/11/tokens", Valid: func(int, *http.Request) hostile.Resp {
			return hostileMTJSON(201, `{"data":{"token":"`+hostileMTIssued+`","id":42,"prefix":"kx_machine_ab","expires_at":null}}`)
		}},
		{Name: "list", Method: "GET", Prefix: "/api/v1/projects/3/machine-identities/11/tokens", Valid: func(int, *http.Request) hostile.Resp {
			return hostileMTJSON(200, `{"data":{"tokens":[{"id":42,"name":"ci-token","prefix":"kx_machine_ab","revoked":false}]}}`)
		}},
		{Name: "revoke", Method: "DELETE", Prefix: "/api/v1/projects/3/machine-identities/11/tokens/42", Valid: func(int, *http.Request) hostile.Resp {
			return hostileMTJSON(200, `{"data":null,"message":"token revoked"}`)
		}},
	}
}

// ── strict decoders (from the documented wire format, not from the CLI) ───────

func hostileMTProjectsOK(b []byte) bool {
	var v struct {
		Data struct {
			Projects []struct {
				ID   *int    `json:"id"`
				Name *string `json:"name"`
			} `json:"projects"`
		} `json:"data"`
	}
	if json.Unmarshal(b, &v) != nil {
		return false
	}
	for _, p := range v.Data.Projects {
		if p.ID != nil && *p.ID == 3 && p.Name != nil && *p.Name == "infra" {
			return true
		}
	}
	return false
}

func hostileMTIdentitiesOK(b []byte) bool {
	var v struct {
		Data struct {
			Machines []struct {
				ID   *int    `json:"id"`
				Name *string `json:"name"`
			} `json:"machine_identities"`
		} `json:"data"`
	}
	if json.Unmarshal(b, &v) != nil {
		return false
	}
	for _, m := range v.Data.Machines {
		if m.ID != nil && *m.ID == 11 && m.Name != nil && *m.Name == "ci-runner" {
			return true
		}
	}
	return false
}

// hostileMTIssueToken is the strict reading of the 201 body: the raw token, ok.
// data.token and data.id are required (the id is the handle the operator needs to revoke
// a token); data.prefix is display-only metadata, so absent/null is accepted (rejecting a
// reply that carries a usable token would lose the token) but a non-string still fails to
// decode, as in the CLI. Read this way since INV-CLI-machine-token-file-holds-token.
func hostileMTIssueToken(b []byte) (string, bool) {
	var v struct {
		Data *struct {
			Token  *string `json:"token"`
			ID     *int    `json:"id"`
			Prefix *string `json:"prefix"`
		} `json:"data"`
	}
	if json.Unmarshal(b, &v) != nil || v.Data == nil || v.Data.Token == nil || v.Data.ID == nil {
		return "", false
	}
	tok := *v.Data.Token
	if tok == "" || !utf8.ValidString(tok) {
		return "", false
	}
	for _, r := range tok {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", false
		}
	}
	return tok, true
}

func hostileMTIssueOK(b []byte) bool { _, ok := hostileMTIssueToken(b); return ok }

// hostileMTObjectOrNull is the list reading: the answer must decode into the
// response struct. A JSON null decodes to an empty struct and the CLI prints
// "No tokens found." (no local effect), so null is accepted; arrays and scalars
// are not.
func hostileMTObjectOrNull(b []byte) bool {
	var v map[string]json.RawMessage
	return json.Unmarshal(b, &v) == nil
}

// hostileMTJudge applies O5 to one consumed route of a call that reported
// success and returns the delivered body, or nil.
func hostileMTJudge(h *hostile.Harness, route string, ok func([]byte) bool, status ...int) []byte {
	seen, kind := h.Delivery(route, ok, status...)
	switch kind {
	case "":
		if !ok(seen) && !hostile.HasDuplicateKeys(seen) {
			h.Violate("O5/invalid-body-accepted/%s: the command succeeded on a body the strict decoder rejects", route)
		}
	case "transport":
		h.Violate("O5/transport-error-ignored/%s: the command succeeded although the exchange ended in a transport error", route)
	case "status":
		h.Violate("O5/bad-status-accepted/%s: the command succeeded on a final status outside %v", route, status)
	default:
		h.Violate("O5/incomplete/%s: the command succeeded on a response that was not delivered whole", route)
	}
	return seen
}

type hostileMTRun struct {
	h        *hostile.Harness
	creds    string // credentials file path
	seeded   []byte // its bytes before the call
	outPath  string // --output-file (issue only)
	outDir   string
	cmdErr   error
	stdout   string
	stderr   string
	cmdIndex int
}

// runMachineTokenHostile drives one command against the hostile server and
// applies the effect oracles. It returns the harness (not yet finished).
func runMachineTokenHostile(t *testing.T, cmdIndex int, p hostile.Program, known []hostile.Known) *hostileMTRun {
	t.Helper()
	cfgDir := t.TempDir()
	t.Setenv("HOME", cfgDir)
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	t.Setenv("APPDATA", cfgDir)
	t.Setenv("KEYORIX_TOKEN_FILE", "")
	t.Setenv("KEYORIX_CA_FILE", "")

	r := &hostileMTRun{cmdIndex: cmdIndex, outDir: t.TempDir()}
	r.h = hostile.New(hostile.Config{
		Routes: hostileMTRouteSet(), Program: p,
		CallTimeout: 3 * time.Second, RequestCeiling: 3,
		Credentials: []string{hostileMTToken},
		Known:       known,
	})

	path, err := credstore.DefaultPath()
	if err != nil {
		r.h.Violate("HARNESS: credstore path: %v", err)
		return r
	}
	r.creds = path
	if err := credstore.NewFileStore(path).Save(credstore.Credentials{ServerURL: "https://seed.invalid", Token: "kx-seeded-session-token", ActiveProject: "infra"}); err != nil {
		r.h.Violate("HARNESS: seed credentials: %v", err)
		return r
	}
	r.seeded, _ = os.ReadFile(path) //nolint:gosec
	t.Setenv("KEYORIX_SERVER", r.h.URL())
	t.Setenv("KEYORIX_TOKEN", hostileMTToken)

	machineTokenProjectName, machineTokenIssueName = "infra", "ci-token"
	machineTokenRevokeForce = true
	r.outPath = filepath.Join(r.outDir, "ci.token")
	if cmdIndex == hostileMTCmdIssue {
		machineTokenIssueOutputFile = r.outPath
	}
	defer func() {
		machineTokenProjectName, machineTokenIssueName, machineTokenIssueOutputFile = "", "", ""
		machineTokenRevokeForce = false
	}()

	_ = r.h.Run("machine token", func(ctx context.Context) error {
		r.stdout, r.stderr = hostileMTCapture(t, func() {
			switch cmdIndex {
			case hostileMTCmdIssue:
				r.cmdErr = runMachineTokenIssue(machineTokenIssueCmd, []string{"ci-runner"})
			case hostileMTCmdRevoke:
				r.cmdErr = runMachineTokenRevoke(machineTokenRevokeCmd, []string{"ci-runner", "42"})
			default:
				r.cmdErr = runMachineTokenList(machineTokenListCmd, []string{"ci-runner"})
			}
		})
		return r.cmdErr
	})
	r.judge(p)
	return r
}

func (r *hostileMTRun) judge(p hostile.Program) {
	h := r.h
	// The credentials file is never touched by these commands.
	if now, err := os.ReadFile(r.creds); err != nil || !bytes.Equal(now, r.seeded) { //nolint:gosec
		h.Violate("O5/credentials-file-changed: the credentials file differs after the command (read err: %v)", err)
	}
	// Nothing but the (optional) token file appears next to it.
	ents, _ := os.ReadDir(r.outDir)
	for _, e := range ents {
		if e.Name() != "ci.token" {
			h.Violate("O5/stray-file: unexpected entry %q next to the token file", e.Name())
		}
	}
	_, statErr := os.Stat(r.outPath)
	fileThere := statErr == nil
	if r.cmdIndex != hostileMTCmdIssue && fileThere {
		h.Violate("O5/stray-file: a token file exists after a command that has no --output-file")
	}

	if r.cmdErr != nil {
		if r.cmdIndex == hostileMTCmdIssue && fileThere {
			h.Violate("O5/failed-issue-left-file: the command failed but the token file still exists")
		}
		if p.Pristine() {
			h.Violate("O6 LIVENESS: pristine server: the command failed: %v", r.cmdErr)
		}
		return
	}

	// The command reported success: every route it consumed must have delivered
	// a complete, documented, strictly decodable answer.
	hostileMTJudge(h, "projects", hostileMTProjectsOK, 200)
	hostileMTJudge(h, "identities", hostileMTIdentitiesOK, 200)
	switch r.cmdIndex {
	case hostileMTCmdIssue:
		seen := hostileMTJudge(h, "issue", hostileMTIssueOK, 201)
		tok, ok := hostileMTIssueToken(seen)
		got, rerr := os.ReadFile(r.outPath) //nolint:gosec
		switch {
		case rerr != nil:
			h.Violate("O5/success-without-token-file: the command succeeded but the token file cannot be read: %v", rerr)
		case ok && !hostile.HasDuplicateKeys(seen) && string(got) != tok+"\n":
			h.Violate("O5/token-file-differs: the token file does not hold the strictly decoded token plus one newline")
		case !ok && !hostile.HasDuplicateKeys(seen):
			h.Violate("O5/token-file-written-without-token: the token file exists (%d bytes) although the 201 body is not a token response", len(got))
		}
		if st, err := os.Stat(r.outPath); err == nil && st.Mode().Perm() != 0o600 {
			h.Violate("O5/token-file-mode: %v, want 0600", st.Mode().Perm())
		}
		// A token of fewer than 8 bytes ("0" is a legal mutated token) is a substring of
		// the success line (mode 0600, id, path) by chance: not judged, ARTIFACT of the
		// substring oracle, found by the first fuzz run after the fix.
		if ok && len(tok) >= 8 && (strings.Contains(r.stdout, tok) || strings.Contains(r.stderr, tok)) {
			h.Violate("O7 LEAK: the issued token reached the terminal although --output-file was given")
		}
	case hostileMTCmdRevoke:
		// Revoke has no local effect and runMachineTokenRevoke deliberately accepts
		// any 2xx without reading the body (a DELETE may answer 200, 202 or 204):
		// the judged property is a complete, 2xx, error-free delivery.
		hostileMTJudge(h, "revoke", func([]byte) bool { return true }, 200, 201, 202, 203, 204, 205, 206)
		if !strings.Contains(r.stdout, "revoked") {
			h.Violate("O5/revoke-silent-success: no confirmation printed")
		}
	default:
		// List has no local effect either; it needs 200 and a body that parses as a
		// JSON object (a missing tokens array prints "No tokens found.").
		hostileMTJudge(h, "list", hostileMTObjectOrNull, 200)
	}
	if p.Pristine() {
		if r.cmdIndex == hostileMTCmdIssue {
			if got, _ := os.ReadFile(r.outPath); string(got) != hostileMTIssued+"\n" { //nolint:gosec
				h.Violate("O6 LIVENESS: pristine issue wrote %q, want the raw token and a newline", got)
			}
		}
	}
}

// hostileMTCapture is captureStdoutAndStderr with the pipes drained while fn runs:
// the shared helper reads only after fn returns, so a command printing more than the
// 64 KiB pipe buffer (a hostile 345 KB list reply) blocks forever in its own write and
// looked like an O2 hang (ARTIFACT of the capture helper, not of the CLI).
func hostileMTCapture(t *testing.T, fn func()) (stdout, stderr string) {
	t.Helper()
	or, ow, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	er, ew, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	origOut, origErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = ow, ew
	type res struct{ b []byte }
	oc, ec := make(chan res, 1), make(chan res, 1)
	go func() { b, _ := io.ReadAll(or); oc <- res{b} }()
	go func() { b, _ := io.ReadAll(er); ec <- res{b} }()
	fn()
	os.Stdout, os.Stderr = origOut, origErr
	_ = ow.Close()
	_ = ew.Close()
	return string((<-oc).b), string((<-ec).b)
}

// hostileMTFold removes the programs the CLI cannot be judged on (see header).
func hostileMTFold(p hostile.Program) hostile.Program {
	switch p.Fault {
	case 4, 9: // hang, partial-headers-hang: the CLI's 60 s timeout, no caller context
		p.Fault = 0
	case 5: // slow-drip: with a gzip bomb or a redirect the drip outlasts the CLI's 60 s
		// timeout (both replayed on the pre-fix base commit): same class as the hang faults
		p.Fault = 0
	}
	// Revoke never reads the body and a 204/205 cannot carry one: a content-encoded body
	// on that route ends the exchange "incomplete" on the server's side while the client
	// has (correctly) succeeded. The route index is the position in hostileMTRouteSet.
	if p.Route%5 == 4 && p.Enc != 0 {
		p.Enc = 0
	}
	return p
}

func FuzzMachineTokenHostileServer(f *testing.F) {
	for c := range 3 {
		f.Add(append([]byte{byte(c)}, hostile.Encode(hostile.Program{})...))
	}
	for _, p := range []hostile.Program{
		{Route: 2, Occ: 1, Ops: []hostile.Op{{Code: 1, A: 2}}},        // a field removed from the 201 body
		{Route: 2, Occ: 1, Ops: []hostile.Op{{Code: 1, A: 0}}},        // another node removed
		{Route: 2, Occ: 1, Ops: []hostile.Op{{Code: 6, A: 2, B: 14}}}, // a field replaced by the canary
		{Route: 2, Occ: 1, Ops: []hostile.Op{{Code: 6, A: 2, B: 5}}},  // a field replaced by a CRLF shape
		{Route: 2, Occ: 1, Status: 1},                                 // 200 instead of 201
		{Route: 2, Occ: 1, Status: 3}, {Route: 2, Occ: 1, Status: 4},  // 202, 204
		{Route: 2, Occ: 1, Status: 16}, {Route: 2, Occ: 1, Status: 10}, // 500, 400
		{Route: 2, Occ: 1, Trunc: 14}, {Route: 2, Occ: 1, Trunc: 1}, // body cut short, empty
		{Route: 2, Occ: 1, CT: 2}, {Route: 2, Occ: 1, Frame: 3}, {Route: 2, Occ: 1, Fault: 2},
		{Route: 2, Occ: 1, Redir: 1}, {Route: 2, Occ: 1, Redir: 3},
		{Route: 4, Occ: 1, Status: 4}, {Route: 4, Occ: 1, Status: 3}, // revoke 204 / 202
		{Route: 4, Occ: 1, Trunc: 1}, {Route: 3, Occ: 1, Trunc: 10},
		{Route: 0, Occ: 1, Ops: []hostile.Op{{Code: 1, A: 0}}}, {Route: 1, Occ: 1, Status: 1},
	} {
		for c := range 3 {
			f.Add(append([]byte{byte(c)}, hostile.Encode(p)...))
		}
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		cmdIndex := hostileMTCmdIssue
		if len(in) > 0 {
			cmdIndex = int(in[0]) % 3
			in = in[1:]
		}
		prog := hostileMTFold(hostile.Decode(in))
		r := runMachineTokenHostile(t, cmdIndex, prog, hostileMTKnown())
		defer r.h.Close()
		r.h.Finish(t.Fatalf)
	})
}

// hostileMTKnown lists triaged, still-open findings (RULES.md amendment 10).
// The reproducer test below replays each entry with the entry NOT applied.
func hostileMTKnown() []hostile.Known {
	return []hostile.Known{{
		// HARDENING: a server-chosen expires_at that is not a timestamp makes the
		// generated client's time.Time decoder fail, and runMachineTokenIssue wraps that
		// error, so the server's string is echoed to the operator's terminal inside
		// `parsing time "<value>"` (Go quotes it, so control bytes arrive escaped). It is
		// server-chosen text in an error, not a credential. The issue fix does not change
		// this (the wrapped decode error was already printed before it).
		ID:     "HK-MT-ISSUE-EXPIRES-AT-ECHO",
		Class:  "HARDENING",
		Prefix: "O7 LEAK: machine token: error text contains",
		// Shape: route=issue, a node (expires_at) replaced by the canary string; the
		// program is the one the fuzzer found, not a hand-minimised one.
		Repro: hostile.Program{Route: 207, Ops: []hostile.Op{{Code: 49, A: 69, B: 57}, {Code: 101, A: 118, B: 66}, {Code: 57, A: 65, B: 48}, {Code: 90, A: 57, B: 48}}},
	}}
}

// TestMachineTokenHostileKnownFindingsReproduce goes red when a finding is fixed
// (then delete the entry), so a Known entry cannot outlive its bug.
func TestMachineTokenHostileKnownFindingsReproduce(t *testing.T) {
	for _, k := range hostileMTKnown() {
		t.Run(k.ID, func(t *testing.T) {
			r := runMachineTokenHostile(t, hostileMTCmdIssue, k.Repro, nil)
			defer r.h.Close()
			hostile.RequireKnownReproduces(t, k, r.h)
		})
	}
}

// TestMachineTokenHostilePristine is the liveness control (O6) as an ordinary
// test, so a broken harness fails in `go test` without fuzzing.
func TestMachineTokenHostilePristine(t *testing.T) {
	for c, name := range []string{"issue", "revoke", "list"} {
		t.Run(name, func(t *testing.T) {
			r := runMachineTokenHostile(t, c, hostile.Program{}, nil)
			defer r.h.Close()
			if r.cmdErr != nil {
				t.Fatalf("pristine %s failed: %v", name, r.cmdErr)
			}
			if vs := r.h.Evaluate(); len(vs) != 0 {
				t.Fatalf("pristine %s reported violations: %v", name, vs)
			}
		})
	}
}
