package middleware

import (
	"bytes"
	"io"
	"net/http"
	"slices"
	"strings"
)

// RejectNULInput answers 400 in the API's JSON error shape when a request carries a NUL
// character (U+0000) in a place a handler turns into a string: a path segment, a query
// value, or the body. PostgreSQL cannot store NUL in text (SQLSTATE
// 22021), so a handler that passes one on answered 500 for what is a malformed request;
// SQLite accepts it, so the defect was invisible there. Refusing it once, before any
// handler or storage call, makes the answer the same on both backends.
//
// The body is checked whatever its Content-Type says: the handlers decode JSON without
// looking at the header, so a body sent with no type, text/plain or a form type reaches
// the same decoder. A form-encoded NUL is the text %00, not the byte, and is not refused.
//
// bodyExempt, when it returns true for a request, skips the body check only (the path and
// query are always checked): it is for the routes whose JSON string is an opaque payload
// that is encrypted, never matched or stored as text (the secret value). A future route
// that reads a raw binary body must be added there too.
//
// Not covered, by design: headers (no handler stores one as text without validating it
// first).
func RejectNULInput(bodyExempt func(*http.Request) bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if hasNUL(r.URL.Path) || hasNUL(r.URL.RawQuery) || hasNULEscaped(r.URL.RawPath) {
				writeNULRefused(w)
				return
			}
			if q := r.URL.Query(); queryHasNUL(q) {
				writeNULRefused(w)
				return
			}
			if r.Body != nil && r.Body != http.NoBody && (bodyExempt == nil || !bodyExempt(r)) {
				body, err := io.ReadAll(r.Body)
				if err == nil && jsonHasNUL(body) {
					writeNULRefused(w)
					return
				}
				// Hand the handler exactly what it would have read: the bytes, then the
				// read error (a body over the limit stays a *http.MaxBytesError).
				var tail io.Reader = bytes.NewReader(body)
				if err != nil {
					tail = io.MultiReader(tail, errReader{err})
				}
				r.Body = io.NopCloser(tail)
			}
			next.ServeHTTP(w, r)
		})
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func hasNUL(s string) bool { return strings.ContainsRune(s, 0) }

// hasNULEscaped reports a %00 in a raw (still percent-encoded) string.
func hasNULEscaped(raw string) bool { return strings.Contains(raw, "%00") }

func queryHasNUL(q map[string][]string) bool {
	for k, vs := range q {
		if hasNUL(k) {
			return true
		}
		if slices.ContainsFunc(vs, hasNUL) {
			return true
		}
	}
	return false
}

// jsonHasNUL reports a raw 0x00 byte, or the six-character escape \u0000 that is not
// itself escaped (an even run of backslashes before the backslash that starts it).
func jsonHasNUL(b []byte) bool {
	if bytes.IndexByte(b, 0) >= 0 {
		return true
	}
	const esc = `\u0000`
	for off := 0; ; {
		i := bytes.Index(b[off:], []byte(esc))
		if i < 0 {
			return false
		}
		i += off
		n := 0
		for j := i - 1; j >= 0 && b[j] == '\\'; j-- {
			n++
		}
		if n%2 == 0 {
			return true
		}
		off = i + 1
	}
}

func writeNULRefused(w http.ResponseWriter) {
	w.Header().Set(hdrContentType, mimeJSON)
	w.WriteHeader(http.StatusBadRequest)
	_, _ = w.Write([]byte(`{"success":false,"error":"ValidationError","message":"request contains a NUL character","code":400}` + "\n"))
}
