package handlers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/server/middleware"
)

// KVALUSE-1 pair: user-roles body. The route authorises at the scope that
// middleware.ScopeFromRoleAssignmentBody reads from the body; the handler
// (AssignRole / RemoveRole) then decodes the same bytes again and grants at the
// scope it reads. A grant is safe only if both readings are the same scope.
//
// Oracle (roleScopeDifferential): for one body, when the middleware accepts AND
// the handler's decode accepts, the (project_id, environment_id) pair must be
// identical. Both consumers are driven through their real decode step: the
// middleware function itself, and the handler's `json.NewDecoder(r.Body).Decode`
// into the handler's own request types.
//
// What this does NOT verify: that the handler's decode is the only thing that
// shapes its scope (validator tags, roleExpiryValid and core checks run after);
// that the route is wired with this middleware (router.go does, checked by
// TestValidateUseRoleScope_HandlersDecodeWithJSONDecoder only as far as the
// decode lines); parsers outside encoding/json (a proxy that rewrites or
// deduplicates the body); the middleware-rejects/handler-accepts direction
// (fail closed, counted but never asserted); bodies above the body cap.
//
// Expected result: green. Both sides use encoding/json (duplicate key: last
// wins; field names: case-insensitive; numbers: same uint rules), and the doc in
// json_decode_boundedwork_fuzz_test.go already records why a differential
// between them cannot diverge today. This target is a regression guard for the
// day one side changes library or struct shape, and its red proof below shows
// it would notice.

type scopeReader func(body []byte) (core.Scope, error)

func realRoleScope(body []byte) (core.Scope, error) {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/user-roles", bytes.NewReader(body))
	return middleware.ScopeFromRoleAssignmentBody(req, nil)
}

// handlerRoleScope reproduces the handler's decode step for both routes.
func handlerRoleScope(body []byte) (assign, remove core.Scope, aErr, rErr error) {
	var a AssignRoleRequest
	aErr = json.NewDecoder(bytes.NewReader(body)).Decode(&a)
	var r RemoveRoleRequest
	rErr = json.NewDecoder(bytes.NewReader(body)).Decode(&r)
	return core.Scope{ProjectID: a.ProjectID, EnvironmentID: a.EnvironmentID},
		core.Scope{ProjectID: r.ProjectID, EnvironmentID: r.EnvironmentID}, aErr, rErr
}

// roleScopeDifferential returns a non-empty description when the two readings
// disagree on an accepted body.
func roleScopeDifferential(mw scopeReader, body []byte) string {
	ms, mErr := mw(body)
	as, rs, aErr, rErr := handlerRoleScope(body)
	if mErr != nil {
		return "" // fail closed: route refuses before the handler runs
	}
	if aErr == nil && ms != as {
		return fmt.Sprintf("assign: middleware scope %+v, handler scope %+v", ms, as)
	}
	if rErr == nil && ms != rs {
		return fmt.Sprintf("remove: middleware scope %+v, handler scope %+v", ms, rs)
	}
	return ""
}

var roleScopeSeeds = []string{
	`{"user_id":1,"role_id":2}`,
	`{"user_id":1,"role_id":2,"project_id":3,"environment_id":4}`,
	`{"project_id":1,"project_id":2}`, // duplicate key
	`{"project_id":1,"Project_ID":2}`, // case-folded duplicate
	`{"PROJECT_ID":7}`,                // case-insensitive name
	`{"project_id":1.0}`,              // number forms
	`{"project_id":1e0}`,
	`{"project_id":-0}`,
	`{"project_id":4294967296}`,
	`{"project_id":18446744073709551616}`,
	`{"project_id":"5"}`,
	`{"project_id":null,"environment_id":null}`,
	`{"project_id":5}{"project_id":6}`,             // trailing second value
	`{"project_id":5} x`,                           // trailing garbage
	"\xef\xbb\xbf{\"project_id\":5}",               // BOM
	`{"project_id":9}`,                             // escaped key
	`{"project_id":3,"unknown":{"project_id":99}}`, // nested decoy
	`[{"project_id":3}]`,
	``,
}

func FuzzValidateUseRoleScope(f *testing.F) {
	for _, s := range roleScopeSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		if d := roleScopeDifferential(realRoleScope, body); d != "" {
			t.Fatalf("VALIDATE-USE role scope: %s (body sha256-addressed by the fuzz corpus entry; bytes not logged)", d)
		}
	})
}

// plantedFirstKeyWins reads the body with a different parser: token stream,
// first duplicate wins, field names matched case-sensitively.
func plantedFirstKeyWins(body []byte) (core.Scope, error) {
	var s core.Scope
	if len(body) == 0 {
		return s, nil
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	tok, err := dec.Token()
	if err != nil {
		return s, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return s, fmt.Errorf("not an object")
	}
	seenP, seenE := false, false
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return s, err
		}
		key, _ := kt.(string)
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return s, err
		}
		var n uint
		switch key {
		case "project_id":
			if !seenP && json.Unmarshal(v, &n) == nil {
				s.ProjectID, seenP = n, true
			}
		case "environment_id":
			if !seenE && json.Unmarshal(v, &n) == nil {
				s.EnvironmentID, seenE = n, true
			}
		}
	}
	return s, nil
}

// TestValidateUseRoleScope_SeedsGreenOnRealMiddleware: the real pair agrees on
// every hand-written confusion seed.
func TestValidateUseRoleScope_SeedsGreenOnRealMiddleware(t *testing.T) {
	for _, s := range roleScopeSeeds {
		if d := roleScopeDifferential(realRoleScope, []byte(s)); d != "" {
			t.Errorf("seed %q: %s", s, d)
		}
	}
}

// TestValidateUseRoleScope_RedProofPlantedParser: a validator that parses with a
// different reader (first key wins, case-sensitive) must be caught.
func TestValidateUseRoleScope_RedProofPlantedParser(t *testing.T) {
	caught := 0
	for _, s := range roleScopeSeeds {
		if roleScopeDifferential(plantedFirstKeyWins, []byte(s)) != "" {
			caught++
		}
	}
	if caught < 2 {
		t.Fatalf("planted first-key-wins/case-sensitive reader caught on %d seeds, want >= 2 (duplicate key and case-folded name)", caught)
	}
	for _, s := range []string{`{"project_id":1,"project_id":2}`, `{"PROJECT_ID":7}`} {
		if roleScopeDifferential(plantedFirstKeyWins, []byte(s)) == "" {
			t.Errorf("planted reader not caught on %q", s)
		}
	}
}

// TestValidateUseRoleScope_HandlersDecodeWithJSONDecoder ties the reproduced
// decode step to the source: both handlers must still decode with
// json.NewDecoder(r.Body).Decode(&req), the step this harness models.
func TestValidateUseRoleScope_HandlersDecodeWithJSONDecoder(t *testing.T) {
	src, err := os.ReadFile("rbac.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, fn := range []string{"func (h *RBACHandler) AssignRole(", "func (h *RBACHandler) RemoveRole("} {
		i := strings.Index(string(src), fn)
		if i < 0 {
			t.Fatalf("%s not found", fn)
		}
		body := string(src)[i:]
		if j := strings.Index(body[len(fn):], "\nfunc "); j > 0 {
			body = body[:len(fn)+j]
		}
		if !strings.Contains(body, "json.NewDecoder(r.Body).Decode(&req)") {
			t.Errorf("%s no longer decodes with json.NewDecoder(r.Body).Decode(&req): update the harness model", fn)
		}
	}
	_ = io.Discard
}
