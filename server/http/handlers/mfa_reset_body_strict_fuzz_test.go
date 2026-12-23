// mfa_reset_body_strict_fuzz_test.go — EMFR1: per-endpoint strict-body fuzz of the two-admin
// MFA reset routes (POST /mfa-reset-requests, .../{id}/approve, .../{id}/cancel), over the
// same real router / handlers / core / SQLite world as FuzzMFAResetStateMachine.
//
// Why a separate target: the state-machine target does not assert a refusal of "a valid object
// followed by stray bytes" per endpoint, and cancel is never sent a body at all. (Request and
// approve now decode with decodeStrictJSONBody, #5684; the former Known classes are gone and
// TestMFAResetBody_TrailingDataRefused is the plain regression test.) Here one valid, otherwise
// fully authorised call is made per program with a hostile TAIL after the body, and the
// verdict depends on the tail alone:
//
//	S1 TAIL-REFUSED   a body whose JSON value is followed by a non-blank tail (a second value,
//	                  garbage, NUL, BOM, "}" ...) answers 4xx and changes NOTHING: no request
//	                  row, no approval, no cancellation, no user credential, no audit row.
//	S2 NO-OVERREFUSAL a tail of JSON whitespace only (space, \t, \r, \n) is still the pristine
//	                  call: 201 / 200 and the intended effect (exactly one new pending row
//	                  for the target / the row approved and the target reset / the row
//	                  cancelled).
//	S3 CANCEL         POST .../cancel decodes no body (mfa_reset.go CancelMFAReset). Whatever
//	                  body it is sent, it either behaves exactly like the bodyless cancel
//	                  (200, that one row pending->cancelled, nothing else) or is refused 4xx
//	                  with no change; never anything else.
//	S4 NO-5XX         no program answers 5xx on a healthy store.
//
// Known (triaged; reproducer test below):
//
//	mfa-reset-cancel-ignores-body    CancelMFAReset (mfa_reset.go:145) never reads the body
//	                                 (EXPECTED-DIFFERENCE: a bodyless endpoint has no body to be
//	                                 strict about; recorded so a later strict decode shows up).
//
// Not verified: the router gate and the real size cap (the world calls the handlers behind a
// stub principal; the cap is checked separately in TestMFAResetBody_SizeCapReachesHandlers
// against the production middleware); unknown request members (see
// TestMFAResetBody_UnknownMemberAccepted, which only records the behaviour); bodies whose first
// value is itself malformed (FuzzMFAResetStateMachine R6); Postgres; the CLI path.
package handlers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	customMiddleware "github.com/keyorixhq/keyorix/server/middleware"
)

const (
	fzKnownCancelNoBody   = "mfa-reset-cancel-ignores-body"
	fzBodyEndpoints       = 3
	fzBodyMaxTail         = 4096
	fzBodyEndpointRequest = 0
	fzBodyEndpointApprove = 1
	fzBodyEndpointCancel  = 2
)

// fzBodyTails are the fixed tail classes; index len(fzBodyTails) selects the raw fuzz bytes.
var fzBodyTails = []string{
	"x", "{}", " {", "\x00", `{"code":"123456"}`, "}", ",", "[]", `"s"`, "0", "null", "\xef\xbb\xbf", "\x00{}", "\n\nx", ")", "//c",
	"", " ", "\n", "\r\n\t ", "\t\t\n", // blank tails: S2
}

func fzTailBlank(tail []byte) bool { return len(bytes.Trim(tail, " \t\r\n")) == 0 }

func fzBodyDecodeTail(data []byte) (endpoint int, tail []byte) {
	at := func(i int) int {
		if i < len(data) {
			return int(data[i])
		}
		return 0
	}
	endpoint = at(0) % fzBodyEndpoints
	sel := at(1) % (len(fzBodyTails) + 1)
	if sel < len(fzBodyTails) {
		return endpoint, []byte(fzBodyTails[sel])
	}
	raw := data
	if len(raw) > 2 {
		raw = raw[2:]
	} else {
		raw = nil
	}
	if len(raw) > fzBodyMaxTail {
		raw = raw[:fzBodyMaxTail]
	}
	return endpoint, raw
}

// fzSnapEq: users, request rows and the audit log are identical.
func fzSnapEq(a, b fzSnap) bool {
	if len(a.users) != len(b.users) || len(a.reqs) != len(b.reqs) || len(a.audit) != len(b.audit) {
		return false
	}
	for id, u := range a.users {
		if v, ok := b.users[id]; !ok || v != u {
			return false
		}
	}
	for id, r := range a.reqs {
		if v, ok := b.reqs[id]; !ok || !fzReqEq(r, v) {
			return false
		}
	}
	for i := range a.audit {
		if a.audit[i] != b.audit[i] {
			return false
		}
	}
	return true
}

// fzBodyCall is one program's outcome.
type fzBodyCall struct {
	endpoint     int
	tail         []byte
	body         []byte
	status       int
	before       fzSnap
	after        fzSnap
	targetID     uint
	requestRowID uint // approve / cancel: the pending row
}

// callBody serves one call with tail appended to the valid body (pristine: no tail; cancel has
// no valid body, so for cancel the body IS the tail).
func (w *mfaFuzzWorld) callBody(tb testing.TB, endpoint int, tail []byte, pristine bool) fzBodyCall {
	tb.Helper()
	c := w.callBodyWith(tb, endpoint, func(canon []byte) []byte {
		switch {
		case endpoint == fzBodyEndpointCancel:
			return append([]byte(nil), tail...)
		case pristine:
			return canon
		}
		return append(append([]byte(nil), canon...), tail...)
	})
	c.tail = tail
	return c
}

// callBodyWith builds the world state a call needs (a pending request, by A, for approve and
// cancel), then serves the one call with the body build(canonical valid body) returns.
func (w *mfaFuzzWorld) callBodyWith(tb testing.TB, endpoint int, build func(canon []byte) []byte) fzBodyCall {
	tb.Helper()
	w.reset(tb)
	c := fzBodyCall{endpoint: endpoint, targetID: w.target.ID}
	m := w.newModel()
	actor := fzA
	if endpoint != fzBodyEndpointRequest {
		viol, _, tr := w.run(tb, []fzOp{fzOpRequest(fzA)})
		require.Equal(tb, "", viol, "setup request: %v", tr)
		rows := w.snap(tb).reqs
		require.Len(tb, rows, 1, "setup request: %v", tr)
		for id := range rows {
			c.requestRowID = id
		}
		m = w.newModel()
		m.lastStep[w.a.ID] = w.clock.now.Unix() / 30 // A's code step is spent by the setup call
		actor = fzB
		if endpoint == fzBodyEndpointCancel {
			actor = fzC
		}
	}
	id, machine, anon := w.uid(actor)
	o := &fzObs{actor: id, machine: machine, anon: anon, m: m, now: w.clock.now}
	var method, path string
	var canon []byte
	switch endpoint {
	case fzBodyEndpointRequest:
		o.op = fzOp{kind: fzRequest, actor: actor}
		method, path = http.MethodPost, "/api/v1/mfa-reset-requests"
		canon = w.body(m, o.op, id)
	case fzBodyEndpointApprove:
		o.op = fzOp{kind: fzApprove, actor: actor}
		o.idStr = strconv.FormatUint(uint64(c.requestRowID), 10)
		method, path = http.MethodPost, "/api/v1/mfa-reset-requests/"+o.idStr+"/approve"
		canon = w.body(m, o.op, id)
	default:
		o.op = fzOp{kind: fzCancel, actor: actor}
		o.idStr = strconv.FormatUint(uint64(c.requestRowID), 10)
		method, path = http.MethodPost, "/api/v1/mfa-reset-requests/"+o.idStr+"/cancel"
	}
	o.body = build(canon)
	c.body = o.body
	c.before = w.snap(tb)
	fzBodyArmed.Store(true)
	c.status, _ = w.dispatch(tb, o, method, path)
	fzBodyArmed.Store(false)
	c.after = w.snap(tb)
	return c
}

// intended reports whether the state delta is exactly the pristine effect of the endpoint.
func (c fzBodyCall) intended() bool {
	switch c.endpoint {
	case fzBodyEndpointRequest:
		if len(c.after.reqs) != len(c.before.reqs)+1 {
			return false
		}
		for id, r := range c.after.reqs {
			if _, old := c.before.reqs[id]; old {
				if !fzReqEq(r, c.before.reqs[id]) {
					return false
				}
				continue
			}
			if r.TargetUserID != c.targetID || r.Status != models.MFAResetStatusPending {
				return false
			}
		}
		return true
	case fzBodyEndpointApprove:
		r, ok := c.after.reqs[c.requestRowID]
		if !ok || r.Status != models.MFAResetStatusApproved || len(c.after.reqs) != len(c.before.reqs) {
			return false
		}
		return !c.after.users[c.targetID].MFA && c.before.users[c.targetID].MFA
	default:
		r, ok := c.after.reqs[c.requestRowID]
		if !ok || r.Status != models.MFAResetStatusCancelled || len(c.after.reqs) != len(c.before.reqs) {
			return false
		}
		for id, u := range c.after.users {
			if c.before.users[id] != u {
				return false
			}
		}
		return true
	}
}

// fzBodyCheck judges one call. It returns a violation ("" = none) and the Known class it passed under.
// With triage=false the Known classes are violations too (the red proofs use that); the fuzz body and
// the reproducers use fzBodyCheck, which passes the triaged classes through as known.
func fzBodyCheck(c fzBodyCall) (viol, known string) {
	v, k := fzBodyCheckRaw(c)
	if k != "" {
		return "", k
	}
	return v, ""
}

// fzBodyCheckRaw returns a violation text even for a Known class, plus the class name.
func fzBodyCheckRaw(c fzBodyCall) (viol, known string) {
	fail := func(f string, a ...any) (string, string) { return "S/" + sprintf(f, a...), "" }
	if c.status >= 500 {
		return fail("S4/5xx endpoint %d tail %.40q answered %d", c.endpoint, c.tail, c.status)
	}
	ok2xx := c.status == http.StatusOK || c.status == http.StatusCreated
	same := fzSnapEq(c.before, c.after)
	blank := fzTailBlank(c.tail)
	switch c.endpoint {
	case fzBodyEndpointCancel:
		switch {
		case ok2xx:
			if c.status != http.StatusOK || !c.intended() {
				return fail("S3/cancel-effect cancel answered %d with a body of %d bytes and the state delta is not the single cancellation", c.status, len(c.tail))
			}
			if !blank {
				return "", fzKnownCancelNoBody
			}
			return "", ""
		case !same:
			return fail("S3/refused-but-changed cancel answered %d with a body %.40q and changed the state", c.status, c.tail)
		}
		return "", ""
	}
	want := http.StatusOK
	if c.endpoint == fzBodyEndpointRequest {
		want = http.StatusCreated
	}
	if blank {
		if c.status != want || !c.intended() {
			return fail("S2/overrefusal endpoint %d, blank tail %q: answered %d (want %d) or the effect is not the pristine one", c.endpoint, c.tail, c.status, want)
		}
		return "", ""
	}
	if ok2xx {
		if c.status == want && c.intended() {
			return fail("S1/tail-accepted endpoint %d applied its effect on a body with trailing data %.40q (status %d)", c.endpoint, c.tail, c.status)
		}
		return fail("S1/tail-accepted-odd endpoint %d answered %d on trailing data %.40q and the delta is not the pristine effect", c.endpoint, c.status, c.tail)
	}
	if !same {
		return fail("S1/refused-but-changed endpoint %d answered %d on trailing data %.40q and changed the state (users/requests/audit)", c.endpoint, c.status, c.tail)
	}
	return "", ""
}

func sprintf(f string, a ...any) string { return fmt.Sprintf(f, a...) }

// FuzzMFAResetBodyStrict: byte 0 selects the endpoint, byte 1 a tail class or "the rest of the
// input is the tail". The accepted-with-tail class is Known and logged; anything else fails.
func FuzzMFAResetBodyStrict(f *testing.F) {
	w := newMFAFuzzWorld(f, "")
	for ep := range fzBodyEndpoints {
		for sel := range len(fzBodyTails) + 1 {
			f.Add([]byte{byte(ep), byte(sel)})
		}
	}
	f.Add(append([]byte{0, byte(len(fzBodyTails))}, []byte("\x00\x00{\"user\":\"target\"}")...))
	f.Fuzz(func(t *testing.T, data []byte) {
		ep, tail := fzBodyDecodeTail(data)
		c := w.callBody(t, ep, tail, false)
		viol, known := fzBodyCheck(c)
		if known != "" {
			t.Logf("HOSTILE-KNOWN[%s]", known)
		}
		if viol != "" {
			t.Fatalf("%s\nendpoint %d status %d body %.80q", viol, ep, c.status, c.body)
		}
	})
}

// wrapRouter replaces the world's router with mutate(next) for the rest of the test.
// The wrapper is armed only around the one call under test (fzBodyArmed), never the setup
// request that creates the pending row. Tests here are sequential.
func (w *mfaFuzzWorld) wrapRouter(mutate func(next http.Handler) http.Handler) {
	orig, mutated := w.router, mutate(w.router)
	w.router = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if fzBodyArmed.Load() {
			mutated.ServeHTTP(rw, r)
			return
		}
		orig.ServeHTTP(rw, r)
	})
}

var fzBodyArmed atomic.Bool

func fzHasTail(body []byte, strictWS bool) bool {
	var v any
	dec := json.NewDecoder(bytes.NewReader(body))
	if dec.Decode(&v) != nil {
		return false
	}
	rest := body[dec.InputOffset():]
	if strictWS {
		return len(rest) > 0
	}
	return !fzTailBlank(rest)
}

// TestMFAResetBody_Control: the pristine call of every endpoint works through this harness and
// the oracle is silent; blank tails keep working.
func TestMFAResetBody_Control(t *testing.T) {
	w := newMFAFuzzWorld(t, "")
	for ep := range fzBodyEndpoints {
		for _, tail := range []string{"", " ", "\n", "\r\n\t "} {
			c := w.callBody(t, ep, []byte(tail), true)
			if ep == fzBodyEndpointCancel {
				c = w.callBody(t, ep, []byte(tail), false)
			}
			viol, known := fzBodyCheck(c)
			require.Equal(t, "", viol, "endpoint %d tail %q status %d", ep, tail, c.status)
			require.Equal(t, "", known)
			require.Contains(t, []int{200, 201}, c.status, "endpoint %d tail %q", ep, tail)
			require.True(t, c.intended(), "endpoint %d tail %q: effect applied", ep, tail)
		}
	}
}

// Regression (#5684): a body followed by extra bytes is refused with the 400 the strict decoder
// gives on the other MFA routes, and nothing changes; a clean body (blank tail) still works.
func TestMFAResetBody_TrailingDataRefused(t *testing.T) {
	w := newMFAFuzzWorld(t, "")
	for _, ep := range []int{fzBodyEndpointRequest, fzBodyEndpointApprove} {
		for _, tail := range []string{"x", "{}", "\x00", `{"code":"1"}`, "}", "\ufeff"} {
			c := w.callBody(t, ep, []byte(tail), false)
			require.Equal(t, http.StatusBadRequest, c.status, "endpoint %d tail %q must be refused", ep, tail)
			require.True(t, fzSnapEq(c.before, c.after), "endpoint %d tail %q: a refused call changed state", ep, tail)
		}
		c := w.callBody(t, ep, []byte(" \n"), true)
		require.Contains(t, []int{200, 201}, c.status, "endpoint %d: a clean body still works", ep)
		require.True(t, c.intended(), "endpoint %d: pristine effect", ep)
	}
}

func TestMFAResetBody_KnownCancelIgnoresBody(t *testing.T) {
	w := newMFAFuzzWorld(t, "")
	for _, tail := range []string{"x", "{", "\x00", `{"a":1}{"b":2}`, "[]"} {
		c := w.callBody(t, fzBodyEndpointCancel, []byte(tail), false)
		viol, known := fzBodyCheck(c)
		require.Equal(t, "", viol)
		require.Equal(t, fzKnownCancelNoBody, known, "tail %q status %d", tail, c.status)
		require.Equal(t, http.StatusOK, c.status)
	}
}

// Evidence for the extra-members question: neither body-reading handler uses
// DisallowUnknownFields, so a body with an extra member is applied. HARDENING only: the same is
// true of the strict-trailing-data MFA handlers fixed under #5649 (decodeStrictJSONBody does not
// disallow unknown fields either), and there is no field a client could set that core reads.
func TestMFAResetBody_UnknownMemberAccepted(t *testing.T) {
	w := newMFAFuzzWorld(t, "")
	for _, ep := range []int{fzBodyEndpointRequest, fzBodyEndpointApprove} {
		c := w.callBodyWith(t, ep, func(canon []byte) []byte {
			return append(append([]byte(nil), canon[:len(canon)-1]...), []byte(`,"is_admin":true,"status":"approved","requested_by":1}`)...)
		})
		require.Contains(t, []int{200, 201}, c.status, "endpoint %d: unknown members are accepted (HARDENING, no DisallowUnknownFields)", ep)
		require.True(t, c.intended(), "endpoint %d: the unknown members changed nothing beyond the pristine effect", ep)
	}
}

// TestMFAResetBody_SizeCapReachesHandlers: the handlers have no size cap of their own
// (json.NewDecoder over r.Body), the cap is the global middleware (server/http/router.go,
// MaxBodyBytesFor). With that middleware at a small cap an oversized body is refused and
// changes nothing; without it the same body is accepted (what the handler alone does).
func TestMFAResetBody_SizeCapReachesHandlers(t *testing.T) {
	pad := `,"pad":"` + strings.Repeat("p", 4096) + `"}`
	for _, capped := range []bool{true, false} {
		w := newMFAFuzzWorld(t, "")
		if capped {
			w.wrapRouter(func(next http.Handler) http.Handler {
				return customMiddleware.MaxBodyBytesFor(func(*http.Request) int64 { return 1024 })(next)
			})
		}
		for _, ep := range []int{fzBodyEndpointRequest, fzBodyEndpointApprove} {
			c := w.callBodyWith(t, ep, func(canon []byte) []byte { return append(append([]byte(nil), canon[:len(canon)-1]...), []byte(pad)...) })
			if capped {
				require.GreaterOrEqual(t, c.status, 400, "endpoint %d: oversized body must be refused under the production cap", ep)
				require.Less(t, c.status, 500)
				require.True(t, fzSnapEq(c.before, c.after), "endpoint %d: refused body changed state", ep)
			} else {
				require.Contains(t, []int{200, 201}, c.status, "endpoint %d: no cap in the handler itself", ep)
			}
		}
	}
}

// TestMFAResetBody_OracleSelftest: red proof of every oracle against test-only wrappers around
// the real router; the strict wrapper is the green proof (a correct handler passes).
func TestMFAResetBody_OracleSelftest(t *testing.T) {
	isCancel := func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/cancel") }
	strict := func(next http.Handler) http.Handler { // a correct handler: refuse before acting
		return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			b := readAll(r)
			if !isCancel(r) && fzHasTail(b, false) {
				http.Error(rw, "trailing", http.StatusBadRequest)
				return
			}
			r.Body = nopCloser(b)
			next.ServeHTTP(rw, r)
		})
	}
	refuseButApply := func(next http.Handler) http.Handler { // acts, then answers 400
		return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			b := readAll(r)
			r.Body = nopCloser(b)
			if fzHasTail(b, false) || (isCancel(r) && len(b) > 0) {
				// the real request/approve handlers now refuse a tail themselves (#5684), so the
				// mutant applies the effect on the tail-less body, as the old lenient decode did
				if !isCancel(r) {
					var v any
					dec := json.NewDecoder(bytes.NewReader(b))
					_ = dec.Decode(&v)
					r.Body = nopCloser(b[:dec.InputOffset()])
				}
				next.ServeHTTP(httptest.NewRecorder(), r)
				http.Error(rw, "trailing", http.StatusBadRequest)
				return
			}
			next.ServeHTTP(rw, r)
		})
	}
	overStrict := func(next http.Handler) http.Handler { // refuses blank tails too
		return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			b := readAll(r)
			if !isCancel(r) && fzHasTail(b, true) {
				http.Error(rw, "trailing", http.StatusBadRequest)
				return
			}
			r.Body = nopCloser(b)
			next.ServeHTTP(rw, r)
		})
	}
	serverError := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(httptest.NewRecorder(), r)
			http.Error(rw, "boom", http.StatusInternalServerError)
		})
	}
	cases := []struct {
		name  string
		wrap  func(http.Handler) http.Handler
		ep    int
		tail  string
		want  string // violation prefix, "" = silent
		known string
	}{
		{"real request", nil, fzBodyEndpointRequest, "x", "", ""},
		{"real approve", nil, fzBodyEndpointApprove, "{}", "", ""},
		{"real cancel", nil, fzBodyEndpointCancel, "x", "", fzKnownCancelNoBody},
		{"strict request", strict, fzBodyEndpointRequest, "x", "", ""},
		{"strict approve", strict, fzBodyEndpointApprove, "\x00", "", ""},
		{"strict request blank", strict, fzBodyEndpointRequest, "\n ", "", ""},
		{"refuse-but-apply request", refuseButApply, fzBodyEndpointRequest, "x", "S/S1/refused-but-changed", ""},
		{"refuse-but-apply approve", refuseButApply, fzBodyEndpointApprove, "{}", "S/S1/refused-but-changed", ""},
		{"refuse-but-apply cancel", refuseButApply, fzBodyEndpointCancel, "x", "S/S3/refused-but-changed", ""},
		{"over-strict request", overStrict, fzBodyEndpointRequest, " ", "S/S2/overrefusal", ""},
		{"over-strict approve", overStrict, fzBodyEndpointApprove, "\n", "S/S2/overrefusal", ""},
		{"5xx", serverError, fzBodyEndpointApprove, "x", "S/S4/5xx", ""},
	}
	for _, tc := range cases {
		w := newMFAFuzzWorld(t, "")
		if tc.wrap != nil {
			w.wrapRouter(tc.wrap)
		}
		c := w.callBody(t, tc.ep, []byte(tc.tail), false)
		viol, known := fzBodyCheckRaw(c)
		if tc.want == "" {
			require.Equal(t, "", viol, "%s: status %d", tc.name, c.status)
		} else {
			require.True(t, strings.HasPrefix(viol, tc.want), "%s: got %q want prefix %q (status %d)", tc.name, viol, tc.want, c.status)
		}
		require.Equal(t, tc.known, known, tc.name)
	}
	// cancel: a cancel that applies a different effect than the single cancellation is S3/cancel-effect
	w := newMFAFuzzWorld(t, "")
	c := w.callBody(t, fzBodyEndpointCancel, []byte("x"), false)
	c.after.users = copyUsers(c.after.users)
	u := c.after.users[c.targetID]
	u.MFA = !u.MFA
	c.after.users[c.targetID] = u
	viol, _ := fzBodyCheckRaw(c)
	require.True(t, strings.HasPrefix(viol, "S/S3/cancel-effect"), viol)
	// a handler that applies its effect on trailing data is S1 with no triage class (red proof of the oracle)
	w = newMFAFuzzWorld(t, "")
	w.wrapRouter(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			b := readAll(r)
			if i := bytes.LastIndexByte(b, '}'); i >= 0 {
				b = b[:i+1]
			}
			r.Body = nopCloser(b)
			next.ServeHTTP(rw, r)
		})
	})
	c = w.callBody(t, fzBodyEndpointRequest, []byte("x"), false)
	viol, known := fzBodyCheckRaw(c)
	require.True(t, strings.HasPrefix(viol, "S/S1/tail-accepted"), viol)
	require.Equal(t, "", known)
}

func readAll(r *http.Request) []byte {
	b, _ := io.ReadAll(r.Body)
	return b
}

func nopCloser(b []byte) io.ReadCloser { return io.NopCloser(bytes.NewReader(b)) }
