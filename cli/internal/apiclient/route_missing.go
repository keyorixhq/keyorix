// route_missing.go -- tells "the server has no route for this request" apart from every
// other 404/405, from what the server really sends, so a CLI newer than its server says
// "the server does not know this command" instead of "not found" (ADR-108 Amendment 2).
package apiclient

import (
	"bytes"
	"encoding/json"
	"net/http"
)

// routerMissingBody is the exact body the server's router writes for a path it has no route
// for (server/http/router.go writeJSONNotFound, pinned by
// server/http/api_version_header_test.go). Handlers answer a missing resource with their own
// message ("Secret not found", ...) and the secret 404 also carries details.reason, so they
// never produce exactly this body.
var routerMissingBody = map[string]any{"success": false, "error": "NotFound", "message": "not found", "code": float64(http.StatusNotFound)}

// routerMethodBody is the router's 405 for a known path with a method it does not have.
var routerMethodBody = map[string]any{"success": false, "error": "MethodNotAllowed", "message": "method not allowed", "code": float64(http.StatusMethodNotAllowed)}

// netHTTPNotFound is net/http's default 404 body, which servers older than the JSON router
// answers sent for an unmatched path.
const netHTTPNotFound = "404 page not found\n"

// RouteMissing reports whether a response with this status and body is the server saying
// it has no route for the request, rather than a handler's answer about a resource:
//
//   - 404 with exactly the router's body (no other keys, so no details.reason), or with
//     net/http's text "404 page not found" (older servers);
//   - 405 with exactly the router's MethodNotAllowed body, or an empty body (older servers,
//     chi's default).
//
// A handler's 404 ("Secret not found" with details.reason, "Notification not found", ...)
// and every 403 (the ADR-096 answer for "absent" and "not yours" alike) are never a missing
// route. Not covered: a handler that passes through an error whose text is exactly
// "not found" with no details would read as a missing route; its exit code is the same 404 one.
func RouteMissing(status int, body []byte) bool {
	switch status {
	case http.StatusNotFound:
		return string(body) == netHTTPNotFound || exactJSON(body, routerMissingBody)
	case http.StatusMethodNotAllowed:
		return len(bytes.TrimSpace(body)) == 0 || exactJSON(body, routerMethodBody)
	}
	return false
}

func exactJSON(body []byte, want map[string]any) bool {
	var got map[string]any
	if json.Unmarshal(body, &got) != nil || len(got) != len(want) {
		return false
	}
	for k, v := range want {
		if got[k] != v {
			return false
		}
	}
	return true
}

// RouteMissingAdvice names the side to update when the server has no route for a command
// this CLI sends: the CLI when the server reported a higher API epoch (it dropped or moved
// the route), the server otherwise (same epoch but an older build, a lower epoch, or no
// epoch header at all, which only older servers omit).
func RouteMissingAdvice() string {
	signal.mu.Lock()
	defer signal.mu.Unlock()
	if signal.serverKnown && signal.server > signal.target {
		return "update the CLI"
	}
	return "update the server"
}
