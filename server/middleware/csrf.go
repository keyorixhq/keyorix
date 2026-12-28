package middleware

import (
	"net/http"

	"github.com/keyorixhq/keyorix/server/middleware/csrfguard"
)

// RequireCSRF enforces the double-submit cookie pattern: a state-changing request
// must echo the csrf_token cookie's value back as the X-CSRF-Token header, or it's
// rejected. This is only meaningful — and only checked — for requests carrying the
// session cookie: a pure-Bearer caller (PAT, machine token, CI/API client) is immune
// to CSRF by construction, since a browser can't be tricked into sending a custom
// header cross-site without this app's CORS config allowlisting the attacker's
// origin (it allowlists none). Requiring the header only for cookie-authenticated
// requests also means the header/cookie value comparison never runs, and a missing
// CSRF cookie never wrongly rejects, a plain Bearer request.
func RequireCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if refusal := csrfguard.Check(r); refusal != "" {
			forbiddenResponse(w, refusal)
			return
		}
		next.ServeHTTP(w, r)
	})
}
