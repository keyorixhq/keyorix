package http

// generic_oracles_nul_test.go — G6, the NUL-input class of the generic status oracle
// (neighbour of G1 in generic_oracles_uncovered_test.go).
//
//	G6 NUL input   a NUL (U+0000) in a path parameter, a query value or a JSON string
//	               (sent as application/json and with no Content-Type) is answered 4xx, never 2xx and never 5xx, on every authenticated
//	               /api/v1 route the router registers (the check sits behind authentication).
//
// Backend: this runs on SQLite (the sweep world), so it cannot see the PostgreSQL error
// itself (SQLSTATE 22021, a 500). What it does see is the precondition: SQLite stores a
// NUL in a text column without complaint, so a handler that passes one to the database
// answers 2xx here, and G6 fails on the 2xx. The PostgreSQL answer is proved separately
// by TestNULInput_PostgresRoutesAnswer400 (skips without KEYORIX_TEST_PG_DSN).
//
// Does NOT verify: routes outside /api/v1 (probes, metrics, SCIM, public auth), a NUL in a header or in a gRPC string field; the
// three secret-value routes are checked for 5xx only (their value is an encrypted
// payload, see secretValueBodyRoute).

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// nulKeys are the parameter and field names a handler turns into a string for a query.
var nulKeys = []string{"q", "search", "name", "username", "email", "filter", "key", "ref", "id", "description", "role", "status"}

// nulClassViolations is G6 for one response. Pure, so the red/green proof can feed it
// doctored statuses. valuePayload marks a request whose NUL is an opaque payload.
func nulClassViolations(route, shape string, status int, valuePayload bool) []string {
	switch {
	case status >= 500:
		return []string{fmt.Sprintf("G6 NUL input: %s [%s] answered %d", route, shape, status)}
	case status >= 200 && status < 300 && !valuePayload:
		return []string{fmt.Sprintf("G6 NUL input: %s [%s] accepted a NUL (%d); a NUL must be refused before storage", route, shape, status)}
	}
	return nil
}

// driveNULClass sends the four NUL shapes to every registered route as the admin and
// returns the violations and the number of requests sent.
func driveNULClass(s *sweep, routes []sweepRoute) (fails []string, sent int) {
	const nulVal = "a%00b"
	for _, rt := range routes {
		if sweepDestructive.MatchString(rt.Pattern) || !strings.HasPrefix(rt.Pattern, "/api/v1/") {
			continue
		}
		plain := sweepParam.ReplaceAllString(rt.Pattern, "1")
		// A route registered ahead of the authentication chain (public) is outside the
		// check by design: an anonymous probe that is not refused 401/403 marks it.
		anon, ok := s.do(sweepReq{Method: rt.Method, Target: plain, Header: http.Header{}, Principal: "anon", Shape: "nul-public-probe", Route: rt.String(), RemoteAddr: s.nextAddr()})
		if !ok || (anon.Code != http.StatusUnauthorized && anon.Code != http.StatusForbidden) {
			continue
		}
		nulPath := sweepParam.ReplaceAllString(rt.Pattern, nulVal)
		var q []string
		for _, k := range nulKeys {
			q = append(q, k+"="+nulVal)
		}
		obj := map[string]any{}
		for _, k := range nulKeys {
			obj[k] = "a\x00b"
		}
		jsonBody, _ := json.Marshal(obj)
		hasBody := rt.Method == http.MethodPost || rt.Method == http.MethodPut || rt.Method == http.MethodPatch

		type nulShape struct {
			name, target, ctype string
			body                []byte
		}
		shapes := []nulShape{{"nul-query", plain + "?" + strings.Join(q, "&"), "", nil}}
		if nulPath != plain && sweepParam.MatchString(rt.Pattern) {
			shapes = append(shapes, nulShape{"nul-path", nulPath, "", nil})
		}
		if hasBody {
			// The handlers decode JSON whatever the Content-Type says, so the same body
			// goes once as application/json and once with no Content-Type at all.
			shapes = append(shapes,
				nulShape{"nul-json", plain, "application/json", jsonBody},
				nulShape{"nul-json-noctype", plain, "", jsonBody})
		}
		for _, sh := range shapes {
			h := http.Header{}
			h.Set("Authorization", "Bearer "+s.w.adminTok)
			if sh.ctype != "" {
				h.Set("Content-Type", sh.ctype)
			}
			r := sweepReq{Method: rt.Method, Target: sh.target, Header: h, Body: sh.body, Principal: "admin", Shape: sh.name, Route: rt.String(), RemoteAddr: s.nextAddr()}
			rec, ok := s.do(r)
			if !ok {
				continue
			}
			sent++
			payload := false
			if sh.body != nil {
				u, _ := url.Parse(sh.target)
				payload = secretValueBodyRoute(httptest.NewRequest(rt.Method, u.Path, nil))
			}
			fails = append(fails, nulClassViolations(rt.String(), sh.name, rec.Code, payload)...)
		}
	}
	return fails, sent
}

func TestGenericOracles_NULInputClass(t *testing.T) {
	s := newSweep(t, 13)
	defer s.close()
	fails, sent := driveNULClass(s, listSweepRoutes(t, s.w.router))
	if sent < 300 {
		t.Fatalf("INVALID RUN: only %d NUL requests reached the router", sent)
	}
	for _, f := range fails {
		t.Errorf("%s", f)
	}
}

// TestGenericOracles_NULInputClassRedGreen: a handler that lets a NUL through (2xx, as
// SQLite would store it) or fails on it (5xx, as PostgreSQL would) turns G6 red; the
// drive without the plant is green. The plant wraps the router, never product code.
func TestGenericOracles_NULInputClassRedGreen(t *testing.T) {
	if v := nulClassViolations("GET /x", "nul-query", 400, false); len(v) != 0 {
		t.Fatalf("a 400 must be green, got %v", v)
	}
	if v := nulClassViolations("POST /api/v1/secrets/", "nul-json", 201, true); len(v) != 0 {
		t.Fatalf("a secret value payload may be accepted, got %v", v)
	}
	s := newSweep(t, 17)
	defer s.close()
	real := s.w.router
	routes := listSweepRoutes(t, real)
	defer func() { s.w.router = real }()

	for name, code := range map[string]int{"accepts NUL": http.StatusOK, "5xx on NUL": http.StatusInternalServerError} {
		s.w.router = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && strings.TrimSuffix(r.URL.Path, "/") == "/api/v1/users" && strings.Contains(r.URL.RawQuery, "%00") {
				// the scratch handler: it never consults the middleware that guards the real one
				w.WriteHeader(code)
				return
			}
			real.ServeHTTP(w, r)
		})
		fails, _ := driveNULClass(s, routes)
		found := false
		for _, f := range fails {
			found = found || strings.Contains(f, "G6 NUL input: GET /api/v1/users/ [nul-query]")
		}
		if !found {
			t.Errorf("plant %q: G6 stayed green, failures: %v", name, fails)
		}
	}
}
