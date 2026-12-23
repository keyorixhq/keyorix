package resporacle

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func resp(status int, hdr map[string]string, body string) *http.Response {
	r := &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	return r
}

func good() map[string]string {
	return map[string]string{"Content-Type": "application/json", "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"}
}

func has(fs []Finding, class string) bool {
	for _, f := range fs {
		if f.Class == class {
			return true
		}
	}
	return false
}

func TestPlantedBadResponses(t *testing.T) {
	tlsReq := httptest.NewRequest("GET", "https://example.com/api/v1/secrets/1", nil)
	tlsReq.TLS = &tls.ConnectionState{}
	plain := httptest.NewRequest("GET", "http://example.com/api/v1/projects", nil)
	cors := httptest.NewRequest("GET", "http://example.com/x", nil)
	cors.Header.Set("Origin", "https://evil.test")
	cases := []struct {
		name  string
		req   *http.Request
		resp  *http.Response
		class string
	}{
		{"stack", plain, resp(500, good(), "goroutine 7 [running]:\nmain.f()\n\t/src/a.go:12 +0x1d"), ClassStackTrace},
		{"panic", plain, resp(500, good(), "panic: runtime error: index out of range"), ClassStackTrace},
		{"gopath", plain, resp(400, good(), `{"error":"open /home/x/work/server/http/h.go:88: bad"}`), ClassGoPath},
		{"modpath", plain, resp(400, good(), `{"error":"github.com/keyorixhq/keyorix/internal/core failed"}`), ClassGoPath},
		{"sql", plain, resp(400, good(), `{"error":"pq: duplicate; SQLSTATE 23505"}`), ClassSQLError},
		{"sql2", plain, resp(400, good(), `ERROR: syntax error at or near "FROM"`), ClassSQLError},
		{"ip", plain, resp(400, good(), `{"error":"dial tcp 10.1.2.3:5432: refused"}`), ClassInternal},
		{"host", plain, resp(400, good(), `{"error":"db.prod.svc unreachable"}`), ClassInternal},
		{"loc", plain, func() *http.Response {
			r := resp(302, good(), "")
			r.Header.Set("Location", "http://192.168.0.5/x")
			return r
		}(), ClassInternal},
		{"nosniff", plain, resp(200, map[string]string{"Content-Type": "application/json"}, "{}"), ClassMissingHdr},
		{"csp", plain, resp(200, map[string]string{"X-Content-Type-Options": "nosniff", "Content-Type": "text/html"}, "<p>"), ClassMissingHdr},
		{"nostore", tlsReq, resp(200, map[string]string{"X-Content-Type-Options": "nosniff", "Strict-Transport-Security": "max-age=1"}, "{}"), ClassMissingHdr},
		{"hsts", tlsReq, resp(200, good(), "{}"), ClassMissingHdr},
		{"cookie", plain, resp(200, func() map[string]string { m := good(); m["Set-Cookie"] = "sid=abc; Path=/"; return m }(), "{}"), ClassCookie},
		{"cookie-secure", tlsReq, resp(200, func() map[string]string { m := good(); m["Set-Cookie"] = "sid=abc; HttpOnly; SameSite=Lax"; return m }(), "{}"), ClassCookie},
		{"powered", plain, resp(200, func() map[string]string { m := good(); m["X-Powered-By"] = "Express"; return m }(), "{}"), ClassVerboseHdr},
		{"server", plain, resp(200, func() map[string]string { m := good(); m["Server"] = "nginx/1.18.0"; return m }(), "{}"), ClassVerboseHdr},
		{"dirlist", plain, resp(200, good(), "<html><title>Index of /backup</title>"), ClassVersion},
		{"cors-star", cors, resp(200, func() map[string]string {
			m := good()
			m["Access-Control-Allow-Origin"] = "*"
			m["Access-Control-Allow-Credentials"] = "true"
			return m
		}(), "{}"), ClassCORS},
		{"cors-reflect", cors, resp(200, func() map[string]string {
			m := good()
			m["Access-Control-Allow-Origin"] = "https://evil.test"
			m["Access-Control-Allow-Credentials"] = "true"
			return m
		}(), "{}"), ClassCORS},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := Check(c.req, c.resp)
			if !has(fs, c.class) {
				t.Fatalf("want class %s, got %v", c.class, fs)
			}
			for _, f := range fs {
				if f.Digest == "" || len(f.Digest) != digestHexLen {
					t.Fatalf("finding without digest: %+v", f)
				}
			}
		})
	}
}

func TestGoodResponsesAreClean(t *testing.T) {
	tlsReq := httptest.NewRequest("GET", "https://example.com/api/v1/secrets/1", nil)
	tlsReq.TLS = &tls.ConnectionState{}
	good := func() map[string]string {
		m := good()
		m["Strict-Transport-Security"] = "max-age=31536000"
		m["Set-Cookie"] = "sid=abc; Path=/; Secure; HttpOnly; SameSite=Strict"
		return m
	}
	plain := httptest.NewRequest("GET", "http://example.com/api/v1/projects", nil)
	for name, tc := range map[string]struct {
		req *http.Request
		r   *http.Response
	}{
		"json-ok":     {plain, resp(200, map[string]string{"Content-Type": "application/json", "X-Content-Type-Options": "nosniff"}, `{"data":{"id":1,"name":"alpha","note":"goroutine pool size is 4"}}`)},
		"error-env":   {plain, resp(404, map[string]string{"Content-Type": "application/json", "X-Content-Type-Options": "nosniff"}, `{"success":false,"error":{"code":"not_found","message":"project not found"}}`)},
		"tls-secret":  {tlsReq, resp(200, good(), `{"data":{"value":"redacted"}}`)},
		"own-host":    {httptest.NewRequest("GET", "http://127.0.0.1:8080/x", nil), resp(200, map[string]string{"X-Content-Type-Options": "nosniff"}, `{"u":"http://127.0.0.1:8080/x"}`)},
		"server-bare": {plain, resp(200, map[string]string{"X-Content-Type-Options": "nosniff", "Server": "keyorix"}, `{}`)},
	} {
		if fs := Check(tc.req, tc.r); len(fs) != 0 {
			t.Errorf("%s: unexpected findings %v", name, fs)
		}
	}
}

func TestCheckLeavesBodyReadableAndStoresNoBytes(t *testing.T) {
	const secretish = "goroutine 7 [running]: TOPSECRET-MARKER"
	r := resp(500, good(), secretish)
	fs := Check(httptest.NewRequest("GET", "http://example.com/x", nil), r)
	if len(fs) == 0 {
		t.Fatal("no finding")
	}
	b, _ := io.ReadAll(r.Body)
	if string(b) != secretish {
		t.Fatalf("body not restored: %q", b)
	}
	for _, f := range fs {
		if strings.Contains(f.Digest+f.Where+f.Class, "TOPSECRET") {
			t.Fatal("evidence bytes leaked into the finding")
		}
	}
	if fs[0].Off != 0 || fs[0].Len == 0 {
		t.Fatalf("offset/len not recorded: %+v", fs[0])
	}
}

func TestExistenceShape(t *testing.T) {
	a := Exchange{Status: 404, Body: []byte(`{"error":"not found"}`)}
	f := Exchange{Status: 403, Body: []byte(`{"error":"forbidden"}`)}
	if !has(ExistenceShape(a, f), ClassExistShape) {
		t.Fatal("differing answers must be flagged")
	}
	if len(ExistenceShape(f, f)) != 0 {
		t.Fatal("equal answers must be clean")
	}
}
