package csrfguard

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// csrfTokenSafe keeps the bytes a cookie value and a header value carry
// unchanged through net/http, so the model below compares what the handler sees.
func csrfTokenSafe(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.', r == '~':
			return r
		}
		return -1
	}, s)
}

// FuzzRequireCSRFDecision pins the rule CSRFProtection.Require applies (Check) to a model of
// the session-bound rule. Refined by hand from sast-emit tuple se5eb90cad
// (crypto-compare); updated for the session binding (INFOSEC-WEB-CSRF-1/-2).
//
// Model: a request passes when its method is not state-changing, or it carries no
// session cookie, or its header is the token bound to that session under the
// ring. The csrf_token cookie plays no part. Anything else is refused. mode picks
// the header: 0 the fuzzed bytes, 1 the session's bound token, 2 the bound token
// of another session, 3 the bound token with the fuzzed bytes appended, 4 the
// bound token with its last character replaced. noRing checks the request with no
// key ring loaded: every request the rule applies to is refused.
//
// Not proven: timing, that the cookie is issued with the right attributes, and that
// Require answers a refusal with 403 without calling the next handler (that
// wiring lives in server/middleware and is covered by csrf_test.go).
func FuzzRequireCSRFDecision(f *testing.F) {
	f.Add("tok", "tok", true, byte(0), byte(1), false)       // bound token: allowed (positive control)
	f.Add("tok", "tok", false, byte(0), byte(0), false)      // bearer only: not subject to CSRF
	f.Add("tok", "tok", true, byte(4), byte(0), false)       // GET: not state-changing
	f.Add("tok", "tok", true, byte(0), byte(0), false)       // cookie == header, not bound: refused
	f.Add("abc", "abd", true, byte(1), byte(0), false)       // differs
	f.Add("", "tok", true, byte(0), byte(2), false)          // another session's token
	f.Add("tok", "x", true, byte(2), byte(3), false)         // bound token with a suffix
	f.Add("tok", "", true, byte(3), byte(4), false)          // bound token, last character changed
	f.Add("tok", "", true, byte(0), byte(0), false)          // no header
	f.Add("", "v1.00000000.", true, byte(0), byte(0), false) // well-formed prefix, unknown key
	f.Add("", "", true, byte(0), byte(1), true)              // bound token, no ring loaded: refused

	ring, err := NewKeyring(nil)
	if err != nil {
		f.Fatal(err)
	}
	methods := []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodGet, http.MethodHead}
	f.Fuzz(func(t *testing.T, cookie, header string, session bool, m, mode byte, noRing bool) {
		cookie, header = csrfTokenSafe(cookie), csrfTokenSafe(header)
		method := methods[int(m)%len(methods)]
		protected := method != http.MethodGet && method != http.MethodHead
		bound := ring.Token("s")
		switch mode % 5 {
		case 1:
			header = bound
		case 2:
			header = ring.Token("other")
		case 3:
			header = bound + header
		case 4:
			last := byte('A')
			if bound[len(bound)-1] == last {
				last = 'B'
			}
			header = bound[:len(bound)-1] + string(last)
		}
		want := !protected || !session || (!noRing && header != "" && header == bound)

		req := httptest.NewRequest(method, "/x", nil)
		if session {
			req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: "s"})
		}
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: CSRFCookieName, Value: cookie})
		}
		if header != "" {
			req.Header.Set(CSRFHeaderName, header)
		}

		use := ring
		if noRing {
			use = nil
		}
		allowed := Check(req, use) == ""
		if allowed != want {
			t.Fatalf("CSRF decision differs from the model: %s session=%v cookie=%q header=%q noRing=%v: allowed=%v, model says %v", method, session, cookie, header, noRing, allowed, want)
		}
	})
}
