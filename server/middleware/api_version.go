package middleware

import (
	"net/http"
	"strconv"

	"github.com/keyorixhq/keyorix/internal/version"
)

// APIVersionHeader carries the server's REST API epoch (internal/version.APIVersion) on
// every HTTP response (ADR-108 Amendment 2). Clients use it only to tell the user which
// side to update; the server never allows or refuses anything because of a client's
// version. The value is the same integer GET /api/v1/version already publishes to
// unauthenticated callers; no build version or commit is ever sent here.
const APIVersionHeader = "Keyorix-Api-Version"

// apiVersionValue is formatted once: the epoch is a compile-time constant.
var apiVersionValue = strconv.Itoa(version.APIVersion)

// APIVersion sets APIVersionHeader before calling next. Registered FIRST in the router
// (server/http/router.go), outside Recovery, so the header is already in the response
// header map when any later middleware or handler answers: a 401 from auth, a 403, the
// router's own 404 and 405, a 429 from a rate limiter, a 503 from WriteContention, a 504
// from the request timeout and the 500 Recovery writes after a panic. Setting a header
// cannot fail or panic, so nothing needs to run before it.
func APIVersion(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(APIVersionHeader, apiVersionValue)
		next.ServeHTTP(w, r)
	})
}
