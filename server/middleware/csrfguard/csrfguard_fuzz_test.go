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

// FuzzRequireCSRFDecision pins the rule RequireCSRF applies (Check) to a model of
// the double-submit rule. Refined by hand from sast-emit tuple se5eb90cad
// (crypto-compare).
//
// Model: a request passes when its method is not state-changing, or it carries no
// session cookie, or the csrf cookie and the header are both non-empty and equal.
// Anything else is refused.
//
// Not proven: timing, that the cookie is issued with the right attributes, and that
// RequireCSRF answers a refusal with 403 without calling the next handler (that
// wiring lives in server/middleware and is covered by csrf_test.go).
func FuzzRequireCSRFDecision(f *testing.F) {
	f.Add("tok", "tok", true, byte(0))    // matching: allowed (positive control)
	f.Add("tok", "tok", false, byte(0))   // bearer only: not subject to CSRF
	f.Add("tok", "tok", true, byte(4))    // GET: not state-changing
	f.Add("abc", "abd", true, byte(1))    // differs in the last byte
	f.Add("abc", "xbc", true, byte(2))    // differs in the first byte
	f.Add("abcdef", "abc", true, byte(3)) // header is a prefix of the cookie
	f.Add("abc", "abcdef", true, byte(0)) // cookie is a prefix of the header
	f.Add("", "tok", true, byte(0))       // no csrf cookie value
	f.Add("tok", "", true, byte(0))       // no header

	methods := []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodGet, http.MethodHead}
	f.Fuzz(func(t *testing.T, cookie, header string, session bool, m byte) {
		cookie, header = csrfTokenSafe(cookie), csrfTokenSafe(header)
		method := methods[int(m)%len(methods)]
		protected := method != http.MethodGet && method != http.MethodHead
		want := !protected || !session || (cookie != "" && header != "" && cookie == header)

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

		allowed := Check(req) == ""
		if allowed != want {
			t.Fatalf("CSRF decision differs from the model: %s session=%v cookie=%q header=%q: allowed=%v, model says %v", method, session, cookie, header, allowed, want)
		}
	})
}
