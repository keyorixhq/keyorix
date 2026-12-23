package middleware

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func serveNUL(t *testing.T, exempt func(*http.Request) bool, method, target, ctype, body string) (code int, reached bool, seen string) {
	t.Helper()
	h := RejectNULInput(exempt)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		b, _ := io.ReadAll(r.Body)
		seen = string(b)
		w.WriteHeader(http.StatusNoContent)
	}))
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, reached, seen
}

func TestRejectNULInput(t *testing.T) {
	const js = "application/json"
	cases := []struct {
		name, target, ctype, body string
		exempt                    bool
		want                      int
	}{
		{"query value", "/x?q=a%00b", "", "", false, 400},
		{"query key", "/x?a%00b=1", "", "", false, 400},
		{"path segment", "/x/a%00b", "", "", false, 400},
		{"json escape", "/x", js, `{"name":"a\u0000b"}`, false, 400},
		{"json escape, +json type", "/x", "application/merge-patch+json", `{"name":"a\u0000b"}`, false, 400},
		{"json raw byte", "/x", js, "{\"name\":\"a\x00b\"}", false, 400},
		{"json escape after escaped backslash", "/x", js, `{"name":"a\\\u0000b"}`, false, 400},
		{"escaped backslash then u0000 text is not a NUL", "/x", js, `{"name":"a\\u0000b"}`, false, 204},
		{"clean json", "/x?q=ab", js, `{"name":"ab"}`, false, 204},
		// The handlers decode JSON whatever the Content-Type says, so the type does not
		// decide whether the body is checked.
		{"json escape, no content type", "/x", "", `{"name":"a\u0000b"}`, false, 400},
		{"json raw byte, no content type", "/x", "", "{\"name\":\"a\x00b\"}", false, 400},
		{"json escape, text/plain", "/x", "text/plain", `{"name":"a\u0000b"}`, false, 400},
		{"json escape, form type", "/x", "application/x-www-form-urlencoded", `{"name":"a\u0000b"}`, false, 400},
		{"raw byte, octet-stream", "/x", "application/octet-stream", "a\x00b", false, 400},
		{"raw byte, multipart", "/x", "multipart/form-data; boundary=b", "a\x00b", false, 400},
		{"form-encoded %00 is not a NUL byte", "/x", "application/x-www-form-urlencoded", "name=a%00b", false, 204},
		{"clean body, no content type", "/x", "", `{"name":"ab"}`, false, 204},
		{"exempt route skips the body, no content type", "/x", "", `{"value":"a\u0000b"}`, true, 204},
		{"exempt route skips the body", "/x", js, `{"value":"a\u0000b"}`, true, 204},
		{"exempt route still checks the query", "/x?q=%00", js, `{"value":"ab"}`, true, 400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var ex func(*http.Request) bool
			if tc.exempt {
				ex = func(*http.Request) bool { return true }
			}
			code, reached, _ := serveNUL(t, ex, http.MethodPost, tc.target, tc.ctype, tc.body)
			if code != tc.want {
				t.Fatalf("got %d, want %d", code, tc.want)
			}
			if tc.want == 400 && reached {
				t.Fatal("the handler ran for a refused request")
			}
		})
	}
}

func TestRejectNULInput_RefusalShape(t *testing.T) {
	h := RejectNULInput(nil)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x?q=%00", nil))
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("content type %q", ct)
	}
	for _, want := range []string{`"success":false`, `"error":"ValidationError"`, `"code":400`} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("body %q lacks %s", rec.Body.String(), want)
		}
	}
}

func TestRejectNULInput_BodyReachesHandlerIntact(t *testing.T) {
	const body = `{"name":"ab","n":1}`
	code, reached, seen := serveNUL(t, nil, http.MethodPost, "/x", "application/json", body)
	if code != 204 || !reached || seen != body {
		t.Fatalf("code=%d reached=%v seen=%q", code, reached, seen)
	}
}

// A body over the size limit must still surface the limiter's error to the handler.
func TestRejectNULInput_KeepsMaxBytesError(t *testing.T) {
	var got error
	h := RejectNULInput(nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, got = io.ReadAll(r.Body)
	}))
	req := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(strings.Repeat("a", 64)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	req.Body = http.MaxBytesReader(rec, req.Body, 8)
	h.ServeHTTP(rec, req)
	if _, ok := errors.AsType[*http.MaxBytesError](got); !ok {
		t.Fatalf("handler read error = %v, want *http.MaxBytesError", got)
	}
}
