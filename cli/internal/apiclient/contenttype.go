package apiclient

import "net/http"

// ContentType returns r's Content-Type header, or "" when r is nil. It lives here so
// subcommands can inspect a generated response's media type without importing net/http
// (INV-CLI-06).
func ContentType(r *http.Response) string {
	if r == nil {
		return ""
	}
	return r.Header.Get("Content-Type")
}
