package http

import (
	"net/http"
	"strings"
)

// secretValueBodyRoute reports whether r is one of the three routes whose JSON body
// carries a secret VALUE (create, update, rotate: the ones under secretBodyLimit). The
// value is an opaque string that is encrypted before it is stored, so a NUL in it is
// payload, not a malformed parameter; RejectNULInput skips the body check there only.
func secretValueBodyRoute(r *http.Request) bool {
	rest, ok := strings.CutPrefix(r.URL.Path, "/api/v1/secrets")
	if !ok || (rest != "" && !strings.HasPrefix(rest, "/")) {
		return false
	}
	switch r.Method {
	case http.MethodPost:
		if rest == "" || rest == "/" {
			return true
		}
		id, ok := strings.CutSuffix(strings.TrimPrefix(rest, "/"), "/rotate")
		return ok && id != "" && !strings.Contains(id, "/")
	case http.MethodPut:
		id := strings.TrimPrefix(rest, "/")
		return id != "" && !strings.Contains(id, "/")
	}
	return false
}
