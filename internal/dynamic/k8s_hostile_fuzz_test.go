package dynamic

// k8s_hostile_fuzz_test.go: FuzzK8sTokenRequestHostileAPI is the hostile-backend
// record-and-mutate target for the Kubernetes dynamic-secrets engine (rules:
// internal/fuzzutil/hostile/RULES.md). The "API server" is a local TLS httptest
// server that serves a valid bound-Secret create, TokenRequest and Secret
// delete, and a mutation program corrupts one of them. KubernetesEngine.Issue
// builds its real minter (newRealK8sMinter) from the CA PEM, exactly as
// production does, so the production TLS and redirect policy is what is tested.
//
// Strict decoders follow the Kubernetes API: TokenRequest.status.token is a
// non-empty string and status.expirationTimestamp an RFC 3339 time; a created
// Secret has metadata.uid. Credentials are the synthetic strings below.

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
)

const (
	hostileK8sBearer = "kx-hostile-k8s-bearer-5d2e"
	hostileK8sToken  = "kx.hostile.sa-token"
	hostileK8sExpiry = "2031-01-02T03:04:05Z"
)

func k8sHostileRoutes() []hostile.Route {
	js := func(s string) hostile.Resp {
		return hostile.Resp{Status: 200, CT: "application/json", Body: []byte(s)}
	}
	created := func(s string) hostile.Resp { // the real API answers create/TokenRequest with 201
		r := js(s)
		r.Status = 201
		return r
	}
	return []hostile.Route{
		{Name: "token", Method: "POST", Prefix: "/api/v1/namespaces/ns/serviceaccounts/", Valid: func(int, *http.Request) hostile.Resp {
			return created(`{"kind":"TokenRequest","apiVersion":"authentication.k8s.io/v1","status":{"token":"` + hostileK8sToken + `","expirationTimestamp":"` + hostileK8sExpiry + `"}}`)
		}},
		{Name: "secret", Method: "POST", Prefix: "/api/v1/namespaces/ns/secrets", Valid: func(int, *http.Request) hostile.Resp {
			return created(`{"kind":"Secret","apiVersion":"v1","metadata":{"name":"x","uid":"1b2c3d4e-0000-4000-8000-000000000001"}}`)
		}},
		{Name: "secretdel", Method: "DELETE", Prefix: "/api/v1/namespaces/ns/secrets/", Valid: func(int, *http.Request) hostile.Resp {
			return js(`{"kind":"Status","apiVersion":"v1","status":"Success"}`)
		}},
		// The two confirmation requests a 404 on the Secret DELETE triggers (issue #5597).
		// They are appended so the existing route indices of the fuzz programs do not move.
		{Name: "secretget", Method: "GET", Prefix: "/api/v1/namespaces/ns/secrets/", Valid: func(int, *http.Request) hostile.Resp {
			return hostile.Resp{Status: 404, CT: "application/json", Body: []byte(k8sNotFoundStatusBody)}
		}},
		{Name: "version", Method: "GET", Prefix: "/version", Valid: func(int, *http.Request) hostile.Resp {
			return js(`{"major":"1","minor":"30","gitVersion":"v1.30.2"}`)
		}},
	}
}

func strictK8sToken(b []byte) (tok string, exp time.Time, expOK, ok bool) {
	var d struct {
		Status *struct {
			Token *string `json:"token"`
			Exp   *string `json:"expirationTimestamp"`
		} `json:"status"`
	}
	if json.Unmarshal(b, &d) != nil || d.Status == nil || d.Status.Token == nil || *d.Status.Token == "" {
		return "", time.Time{}, false, false
	}
	if d.Status.Exp != nil {
		if t, err := time.Parse(time.RFC3339, *d.Status.Exp); err == nil {
			return *d.Status.Token, t, true, true
		}
	}
	return *d.Status.Token, time.Time{}, false, true
}

func strictK8sUID(b []byte) bool {
	var d struct {
		Metadata *struct {
			UID *string `json:"uid"`
		} `json:"metadata"`
	}
	return json.Unmarshal(b, &d) == nil && d.Metadata != nil && d.Metadata.UID != nil && *d.Metadata.UID != ""
}

func FuzzK8sTokenRequestHostileAPI(f *testing.F) {
	f.Add([]byte{})
	// Node numbering is the harness's own, so remove / null / blank every node of the
	// token and the bound-Secret bodies (apiVersion, kind, status, token, expiry,
	// metadata, name, uid) rather than rely on one index meaning one field.
	for route := 0; route <= 1; route++ {
		for a := byte(1); a <= 6; a++ {
			for _, code := range []byte{0, 1, 11} {
				f.Add(hostile.Encode(hostile.Program{Route: route, Ops: []hostile.Op{{Code: code, A: a}}}))
			}
		}
	}
	for _, p := range []hostile.Program{
		{Route: 0, Ops: []hostile.Op{{Code: 0, A: 2}}},       // status -> null
		{Route: 0, Ops: []hostile.Op{{Code: 1, A: 3}}},       // token removed
		{Route: 0, Ops: []hostile.Op{{Code: 11, A: 3}}},      // token -> ""
		{Route: 0, Ops: []hostile.Op{{Code: 1, A: 4}}},       // expiry removed
		{Route: 0, Ops: []hostile.Op{{Code: 6, A: 4, B: 2}}}, // expiry -> "null"
		{Route: 0, Ops: []hostile.Op{{Code: 12, A: 3}}},      // token -> canary
		{Route: 1, Ops: []hostile.Op{{Code: 1, A: 2}}},       // uid removed
		{Route: 0, Redir: 2}, {Route: 1, Redir: 1}, {Route: 0, Redir: 5},
		{Route: 0, Fault: 7}, {Route: 0, Fault: 2}, {Route: 0, Enc: 2},
		{Route: 2, Status: 10}, {Route: 2, Redir: 3},
		{Route: 2, Status: 13}, // secret DELETE -> 404 with a Status-Success body (not NotFound)
	} {
		f.Add(hostile.Encode(p))
	}

	f.Fuzz(func(t *testing.T, prog []byte) {
		h, _ := runK8sHostile(hostile.Decode(prog), k8sKnown)
		defer h.Close()
		h.Finish(t.Fatalf)
	})
}

// k8sKnown lists this target's triaged, still-open findings (hostile.Known;
// issue-ready text in the m32 report). Each has a reproducer test below.
var k8sKnown = []hostile.Known{{
	// EXPECTED-DIFFERENCE: isK8sSuccess (kubernetes.go) deliberately accepts
	// any 2xx; the API server answers create/TokenRequest with 201. Only the
	// sub-tag is suppressed: the exchange was complete and every value check
	// (uid, token, expiry) agreed with the strict decoders.
	ID:     "HK-K8S-ANY-2XX",
	Class:  "EXPECTED-DIFFERENCE",
	Prefix: "O5/bad-status-accepted/2xx-valid-body: Issue",
	// Input fa27efe2ea8f6ef4: route=token status=206.
	Repro: hostile.Program{Route: 0, Status: 5},
}, {
	// EXPECTED-DIFFERENCE: Revoke uses the same any-2xx rule for the Secret
	// DELETE; the API server answers 200 or 202. A server that answers 2xx
	// without deleting can do so with 200 as well, so 204 adds nothing.
	ID:     "HK-K8S-REVOKE-ANY-2XX",
	Class:  "EXPECTED-DIFFERENCE",
	Prefix: "O5/revoke-status: Revoke reported success on final HTTP status ",
	When: func(h *hostile.Harness) bool {
		recs := h.Served("secretdel")
		return len(recs) > 0 && recs[len(recs)-1].Status >= 200 && recs[len(recs)-1].Status < 300
	},
	// Input 36084bde8e5e5c64: route=secretdel status=204.
	Repro: hostile.Program{Route: 2, Status: 4},
}, {
	// HARDENING: the bound-Secret create and the TokenRequest decode ONE JSON
	// value (kubernetes.go, json.NewDecoder(...).Decode) and drainAndClose
	// discards the rest, so a transport/integrity error after the complete
	// value is never seen. Same class as HK-FETCHER/HK-JWKS-TRAILING-*.
	ID:     "HK-K8S-TRAILING-TRANSPORT-ERROR",
	Class:  "HARDENING",
	Prefix: "O5/transport-error-ignored: Issue succeeded",
	// Input 5848f4454dc550cb: route=token frame=cl-too-long.
	Repro: hostile.Program{Route: 0, Frame: 1},
}}

// TestK8sHostileKnownFindingsReproduce replays every k8sKnown entry with the
// entry NOT applied; it goes red when a finding is fixed.
func TestK8sHostileKnownFindingsReproduce(t *testing.T) {
	for _, k := range k8sKnown {
		t.Run(k.ID, func(t *testing.T) {
			h, _ := runK8sHostile(k.Repro, nil)
			defer h.Close()
			hostile.RequireKnownReproduces(t, k, h)
		})
	}
}

// runK8sHostile runs one program against KubernetesEngine.Issue/Revoke and
// applies the target's oracles; the caller calls Finish or Evaluate.
func runK8sHostile(p hostile.Program, known []hostile.Known) (*hostile.Harness, error) {
	return runK8sHostileRoutes(k8sHostileRoutes(), p, known)
}

// runK8sHostileRoutes is runK8sHostile with a caller-chosen route set; it also
// returns the error Revoke reported (nil when no revoke ran).
func runK8sHostileRoutes(routes []hostile.Route, p hostile.Program, known []hostile.Known) (*hostile.Harness, error) {
	h := hostile.New(hostile.Config{
		Routes: routes, Program: p, TLS: true,
		Credentials: []string{hostileK8sBearer}, RequestCeiling: 8,
		Known: known,
	})
	dsn, _ := json.Marshal(map[string]any{
		"namespace": "ns", "service_account": "sa", "revocable": true,
		"api_server": h.URL(), "ca_cert": h.CAPEM(), "token": hostileK8sBearer,
	})
	// The hostile API stands in on loopback; the dial guard is pinned separately by
	// TestKubernetesEngine_DialGuard, so this engine opts out of it.
	e := KubernetesEngine{allowPrivateNetwork: true}

	var cred Credential
	var label string
	err := h.Run("KubernetesEngine.Issue", func(ctx context.Context) error {
		var ie error
		cred, label, ie = e.Issue(ctx, string(dsn), "", 10*time.Minute)
		return ie
	})
	if p.Pristine() && (err != nil || cred.Fields["token"] != hostileK8sToken) {
		h.Violate("O6 LIVENESS: pristine Issue returned %v %v (unmatched: %v)", cred.Fields, err, h.Unmatched())
	}
	if err == nil {
		tokContent := func(b []byte) bool { _, _, _, ok := strictK8sToken(b); return ok }
		uidSeen, uk := h.Delivery("secret", strictK8sUID, 200, 201)
		tokSeen, tk := h.Delivery("token", tokContent, 200, 201)
		// A final 2xx other than 200/201 is still O5/bad-status-accepted; when
		// both exchanges are otherwise complete and every value check below
		// passes it carries the /2xx-valid-body sub-tag (isK8sSuccess accepts
		// any 2xx by design), so a known entry can name exactly that.
		other2xx := false
		if uk == "status" || tk == "status" {
			u2, uk2 := h.Delivery("secret", strictK8sUID, hostile.Status2xx...)
			t2, tk2 := h.Delivery("token", tokContent, hostile.Status2xx...)
			if uk2 != "status" && uk2 != "bad" && tk2 != "status" && tk2 != "bad" {
				uidSeen, uk, tokSeen, tk, other2xx = u2, uk2, t2, tk2, true
			}
		}
		tok, exp, expOK, tokOK := strictK8sToken(tokSeen)
		valueOK := false
		switch {
		case uk == "status" || tk == "status":
			h.Violate("O5/bad-status-accepted: Issue succeeded on a bound-Secret/TokenRequest response whose final HTTP status was not 200/201 (secret=%q token=%q)", uk, tk)
		case uk == "bad" || tk == "bad":
			h.Violate("O5/incomplete: Issue succeeded although the bound-Secret or TokenRequest exchange was incomplete, redirected or had a non-200 status")
		case hostile.HasDuplicateKeys(tokSeen) || hostile.HasDuplicateKeys(uidSeen):
			// duplicate member names: no single correct reading (RFC 8259)
			// not a value disagreement, so the 2xx-valid-body sub-tag below still applies
			valueOK = true
		case !strictK8sUID(uidSeen):
			h.Violate("O5/uid: Issue succeeded with a bound-Secret response that has no uid")
		case !tokOK:
			h.Violate("O5/empty-token: Issue succeeded but the delivered TokenRequest has no token (credential %q)", cred.Fields["token"])
		case cred.Fields["token"] != tok:
			h.Violate("O5/token-value: Issue returned token %q, strict decoder %q", cred.Fields["token"], tok)
		case !expOK && cred.Fields["expiration"] == "":
			h.Violate("O5/expiry-dropped: Issue succeeded with a token that carries no usable expirationTimestamp; the credential is returned with no expiration")
		case expOK && cred.Fields["expiration"] != exp.UTC().Format(time.RFC3339):
			h.Violate("O5/expiry-value: expiration %q vs strict %q", cred.Fields["expiration"], exp)
		default:
			valueOK = true
		}
		if other2xx {
			if valueOK && (uk == "" || uk == "transport") && (tk == "" || tk == "transport") {
				h.Violate("O5/bad-status-accepted/2xx-valid-body: Issue succeeded on a final 2xx other than 200/201 with complete bodies the strict decoders agree with")
			} else {
				h.Violate("O5/bad-status-accepted: Issue succeeded on a bound-Secret/TokenRequest response whose final HTTP status was not 200/201 (secret=%q token=%q)", uk, tk)
			}
		}
		if uk == "transport" || tk == "transport" {
			h.Violate("O5/transport-error-ignored: Issue succeeded although a response ended in a transport/framing/gzip error after the full JSON value")
		}
	}
	var rerr error
	if label != "" {
		rerr = h.Run("KubernetesEngine.Revoke", func(ctx context.Context) error {
			return e.Revoke(ctx, string(dsn), label)
		})
		if rerr == nil {
			recs := h.Served("secretdel")
			if len(recs) == 0 {
				h.Violate("O5/revoke-no-request: Revoke reported success without contacting the API server")
			} else if last := recs[len(recs)-1]; last.Status != 200 && last.Status != 202 && last.Status != 404 {
				h.Violate("O5/revoke-status: Revoke reported success on final HTTP status %d", last.Status)
			} else if last.Status == 404 && !strictK8sNotFoundStatus(last.Seen, last.Complete) {
				// A 404 is "already gone" only when the API server says so with a
				// Status object (reason NotFound). A bare 404 can come from a proxy,
				// an ingress or the wrong host while the bound token still works.
				h.Violate("O5/revoke-404-unverified: Revoke reported success (lease would be stamped revoked) on an HTTP 404 whose body is not a Kubernetes NotFound Status object")
			} else if last.Status == 404 && !k8sNotFoundConfirmed(h) {
				// Even a NotFound Status must be confirmed (issue #5597): by a GET of
				// the Secret that also answers one, or, when that GET is denied, by
				// a /version that answers like an API server.
				h.Violate("O5/revoke-404-unconfirmed: Revoke reported success on a NotFound Status that neither the Secret GET nor (after a denied GET) /version confirmed")
			}
		}
	}
	return h, rerr
}

// k8sNotFoundConfirmed is the oracle's independent reading of the #5597
// confirmation: the last Secret GET served a strict NotFound Status, or it
// answered 401/403 and the last /version served a complete 200 body that is one
// JSON object with non-empty major and minor and a gitVersion starting with "v".
func k8sNotFoundConfirmed(h *hostile.Harness) bool {
	gets := h.Served("secretget")
	if len(gets) == 0 {
		return false
	}
	get := gets[len(gets)-1]
	if get.Status == 404 && strictK8sNotFoundStatus(get.Seen, get.Complete) {
		return true
	}
	if get.Status != 401 && get.Status != 403 {
		return false
	}
	vers := h.Served("version")
	if len(vers) == 0 {
		return false
	}
	v := vers[len(vers)-1]
	if v.Status != 200 || !v.Complete || len(v.Seen) > k8sNotFoundStatusMax {
		return false
	}
	if hostile.HasDuplicateKeys(v.Seen) {
		return true // not judged
	}
	var d struct {
		Major, Minor, GitVersion *string
	}
	if json.Unmarshal(v.Seen, &d) != nil || d.Major == nil || d.Minor == nil || d.GitVersion == nil {
		return false
	}
	return *d.Major != "" && *d.Minor != "" && strings.HasPrefix(*d.GitVersion, "v")
}

// k8sNotFoundStatusMax is the oracle's own bound on a NotFound Status body (a
// real one is well under 1 KiB); a larger 404 body is not accepted as one.
const k8sNotFoundStatusMax = 64 << 10

// strictK8sNotFoundStatus is the oracle's independent reading of "the API
// server says the Secret does not exist": a completely delivered body of at
// most k8sNotFoundStatusMax bytes that is one JSON object with kind "Status" and
// reason "NotFound". A body with duplicate member names has no single correct
// reading (RULES.md amendment 2), so it is not judged here. It does NOT verify
// that the answer really came from an API server (nothing in a body can).
func strictK8sNotFoundStatus(b []byte, complete bool) bool {
	if !complete || len(b) > k8sNotFoundStatusMax {
		return false
	}
	if hostile.HasDuplicateKeys(b) {
		return true // not judged
	}
	var d struct {
		Kind   *string `json:"kind"`
		Reason *string `json:"reason"`
	}
	return json.Unmarshal(b, &d) == nil && d.Kind != nil && *d.Kind == "Status" && d.Reason != nil && *d.Reason == "NotFound"
}

// k8sNotFoundStatusBody is the Status object a Kubernetes API server answers a
// DELETE of a missing Secret with (kind Status, reason NotFound, code 404).
// TODO-CITATION: the shape is not recorded anywhere else in this repo; it is
// the Kubernetes API convention for a NotFound error.
const k8sNotFoundStatusBody = `{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"secrets \"x\" not found","reason":"NotFound","details":{"name":"x","kind":"secrets"},"code":404}`

// k8sRoutesDeleteAnswers returns the standard routes with the Secret DELETE
// pristine answer replaced by status/ct/body.
func k8sRoutesDeleteAnswers(status int, ct, body string) []hostile.Route {
	rs := k8sHostileRoutes()
	for i := range rs {
		if rs[i].Name == "secretdel" {
			rs[i].Valid = func(int, *http.Request) hostile.Resp {
				return hostile.Resp{Status: status, CT: ct, Body: []byte(body)}
			}
		}
	}
	return rs
}

// TestK8sHostileRevoke404 pins the revoke route (issue #5597): a 404 on the
// Secret DELETE ends a revoke as "already gone" only with a Kubernetes NotFound
// Status object; every other 404 must be an error (lease stays unrevoked and is
// retried). Each case runs the full harness (O1-O9) with that DELETE answer as
// the PRISTINE route answer, so the pristine program is the control.
func TestK8sHostileRevoke404(t *testing.T) {
	cases := []struct {
		name    string
		ct      string
		body    string
		wantErr bool
	}{
		{"real NotFound Status (liveness control)", "application/json", k8sNotFoundStatusBody, false},
		{"empty body", "", "", true},
		{"HTML page", "text/html", "<html><body>404 page not found</body></html>", true},
		{"plain text", "text/plain", "404 page not found", true},
		{"other JSON", "application/json", `{"error":"NotFound","code":404}`, true},
		{"Status with another reason", "application/json", `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Forbidden","code":404}`, true},
		{"Status success", "application/json", `{"kind":"Status","apiVersion":"v1","status":"Success"}`, true},
		{"NotFound reason on a non-Status kind", "application/json", `{"kind":"Secret","reason":"NotFound"}`, true},
		{"NotFound Status followed by a second value", "application/json", k8sNotFoundStatusBody + `{"x":1}`, true},
		{"oversized NotFound Status", "application/json", `{"kind":"Status","reason":"NotFound","message":"` + strings.Repeat("a", 1<<20) + `"}`, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, rerr := runK8sHostileRoutes(k8sRoutesDeleteAnswers(404, c.ct, c.body), hostile.Program{}, nil)
			gotErr := rerr != nil
			defer h.Close()
			h.Finish(t.Fatalf)
			if gotErr != c.wantErr {
				t.Fatalf("Revoke error = %v, want error: %v", rerr, c.wantErr)
			}
		})
	}
}
