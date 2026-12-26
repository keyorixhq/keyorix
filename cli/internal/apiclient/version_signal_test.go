package apiclient

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode"
)

// headerServer answers every request with status and the given Keyorix-Api-Version
// values (none when values is nil), plus a fixed body.
func headerServer(t *testing.T, status int, values ...string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for _, v := range values {
			w.Header().Add(APIVersionHeader, v)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func get(t *testing.T, c *http.Client, url string) (int, string) {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v (the version signal must never fail a request)", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// TestVersionSignal_NeverRefuses: against an equal, higher, lower, absent or unreadable
// server epoch, on success and on error answers, the response reaches the caller unchanged
// and nothing but the stderr notice is affected (ADR-108 Amendment 2).
func TestVersionSignal_NeverRefuses(t *testing.T) {
	for _, values := range [][]string{{"1"}, {"2"}, {"0"}, nil, {"-1"}, {"x"}} {
		for _, status := range []int{200, 401, 403, 404, 429, 500} {
			t.Run(fmt.Sprintf("%v/%d", values, status), func(t *testing.T) {
				defer SetVersionNoticeOutput(io.Discard)()
				srv := headerServer(t, status, values...)
				code, body := get(t, NewHardenedHTTPClient(), srv.URL+"/api/v1/secrets")
				if code != status || body != `{"ok":true}` {
					t.Fatalf("answer changed: %d %q", code, body)
				}
			})
		}
	}
}

// TestVersionSignal_OneLineNamingTheSide: the notice names the side to update, appears at
// most once per run, and is empty when the epochs match.
func TestVersionSignal_OneLineNamingTheSide(t *testing.T) {
	cases := []struct {
		name   string
		values []string
		want   string
	}{
		{"equal", []string{"1"}, ""},
		{"equal repeated by a proxy", []string{"1", "1"}, ""},
		{"server higher", []string{"2"}, "update the CLI"},
		{"server lower", []string{"0"}, "update the server"},
		{"absent: an older server", nil, "does not report its API version"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			defer SetVersionNoticeOutput(&out)()
			srv := headerServer(t, 200, tc.values...)
			c := NewHardenedHTTPClient()
			for range 3 {
				get(t, c, srv.URL+"/api/v1/secrets")
			}
			if tc.want == "" {
				if out.Len() != 0 {
					t.Fatalf("matching epochs printed %q", out.String())
				}
				return
			}
			if strings.Count(out.String(), "\n") != 1 || !strings.Contains(out.String(), tc.want) {
				t.Fatalf("want one line containing %q, got %q", tc.want, out.String())
			}
		})
	}
}

// TestVersionSignal_NotDecidedByProxyOrNonAPIAnswers: a 502/503/504 without the header (a
// proxy's answer) and a non-API path (the web tier's /health) do not use up the one notice;
// the next real API answer decides.
func TestVersionSignal_NotDecidedByProxyOrNonAPIAnswers(t *testing.T) {
	var out bytes.Buffer
	defer SetVersionNoticeOutput(&out)()
	c := NewHardenedHTTPClient()
	get(t, c, headerServer(t, 503).URL+"/api/v1/secrets")
	get(t, c, headerServer(t, 200).URL+"/health")
	if out.Len() != 0 {
		t.Fatalf("a proxy or non-API answer decided the notice: %q", out.String())
	}
	get(t, c, headerServer(t, 200, "2").URL+"/api/v1/secrets")
	if !strings.Contains(out.String(), "update the CLI") {
		t.Fatalf("the first real API answer did not decide: %q", out.String())
	}
}

// TestVersionSignal_Suppressed: status and doctor report the versions themselves.
func TestVersionSignal_Suppressed(t *testing.T) {
	var out bytes.Buffer
	defer SetVersionNoticeOutput(&out)()
	SuppressVersionNotice()
	get(t, NewHardenedHTTPClient(), headerServer(t, 200, "2").URL+"/api/v1/version")
	if out.Len() != 0 {
		t.Fatalf("suppressed notice printed %q", out.String())
	}
}

// rawHeaderServer writes a raw HTTP/1.1 answer carrying headerLines verbatim, so a test can
// send bytes net/http's own server would refuse to emit.
func rawHeaderServer(t *testing.T, headerLines string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = http.ReadRequest(bufio.NewReader(conn))
				body := `{"ok":true}`
				_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\n%sContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", headerLines, len(body), body)
			}(conn)
		}
	}()
	return "http://" + ln.Addr().String()
}

// TestVersionSignal_HostileHeader: a huge, negative, non-numeric, conflicting or
// control-character header neither crashes the CLI, nor refuses the request, nor reaches the
// terminal raw: the notice is the fixed "cannot read" line with only printable ASCII.
func TestVersionSignal_HostileHeader(t *testing.T) {
	cases := map[string]string{
		"huge":                "Keyorix-Api-Version: 99999999999999999999999999999\r\n",
		"long":                "Keyorix-Api-Version: " + strings.Repeat("9", 32<<10) + "\r\n",
		"negative":            "Keyorix-Api-Version: -1\r\n",
		"non-numeric":         "Keyorix-Api-Version: one\r\n",
		"conflicting repeats": "Keyorix-Api-Version: 1\r\nKeyorix-Api-Version: 2\r\n",
		"c1 csi and bidi":     "Keyorix-Api-Version: \xc2\x9b31m\u202e1\r\n",
		"plus sign":           "Keyorix-Api-Version: +1\r\n",
		"empty":               "Keyorix-Api-Version: \r\n",
	}
	for name, lines := range cases {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			defer SetVersionNoticeOutput(&out)()
			code, body := get(t, NewHardenedHTTPClient(), rawHeaderServer(t, lines)+"/api/v1/secrets")
			if code != 200 || body != `{"ok":true}` {
				t.Fatalf("answer changed: %d %q", code, body)
			}
			msg := out.String()
			if !strings.Contains(msg, "cannot read") || strings.Count(msg, "\n") != 1 {
				t.Fatalf("want the one fixed unreadable line, got %q", msg)
			}
			for _, r := range strings.TrimSuffix(msg, "\n") {
				if r > unicode.MaxASCII || !unicode.IsPrint(r) {
					t.Fatalf("notice carries a non-printable or non-ASCII rune %U: %q", r, msg)
				}
			}
			if strings.Contains(msg, "pwned") || strings.Contains(msg, "999999") || strings.Contains(msg, "one") && name == "non-numeric" {
				t.Fatalf("raw header value reached the notice: %q", msg)
			}
		})
	}
}

// TestVersionSignal_C0ControlsNeverReachTheSignal: net/http itself refuses a response whose
// header carries a C0 control byte such as ESC (a malformed response, whatever the header's
// name, so not a refusal because of a version), and versionNotice, which never echoes a
// value, is checked on those values directly.
func TestVersionSignal_C0ControlsNeverReachTheSignal(t *testing.T) {
	var out bytes.Buffer
	defer SetVersionNoticeOutput(&out)()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet,
		rawHeaderServer(t, "Keyorix-Api-Version: \x1b[2J\x1b]0;pwned\x07 1\r\n")+"/api/v1/secrets", nil)
	if resp, err := NewHardenedHTTPClient().Do(req); err == nil {
		_ = resp.Body.Close()
		t.Fatalf("net/http accepted a header with ESC/BEL; the hostile-header cases must then cover it end to end")
	}
	if out.Len() != 0 {
		t.Fatalf("a refused response reached the notice: %q", out.String())
	}
	for _, v := range []string{"\x1b[2J\x1b]0;pwned\x07 1", "1\x1b[31m", "1\r\n2", "\x00"} {
		msg := versionNotice([]string{v}, 1)
		if !strings.Contains(msg, "cannot read") || strings.ContainsAny(msg, "\x1b\x07\r\n\x00") || strings.Contains(msg, "pwned") {
			t.Fatalf("versionNotice(%q) = %q", v, msg)
		}
	}
}

// FuzzVersionNotice: no header value makes versionNotice panic or emit anything but
// printable ASCII on one line.
func FuzzVersionNotice(f *testing.F) {
	for _, s := range []string{"1", "2", "0", "-1", "\x1b[31m", "99999999999", " 1 ", ""} {
		f.Add(s, s)
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		for _, values := range [][]string{{a}, {a, b}} {
			msg := versionNotice(values, 1)
			for _, r := range msg {
				if r > unicode.MaxASCII || !unicode.IsPrint(r) {
					t.Fatalf("versionNotice(%q) = %q carries %U", values, msg, r)
				}
			}
		}
	})
}

// TestUserAgent_OnEveryRequest: every request names this CLI build, without changing the
// caller's request.
func TestUserAgent_OnEveryRequest(t *testing.T) {
	defer SetVersionNoticeOutput(io.Discard)()
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Get("User-Agent"))
	}))
	defer srv.Close()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/api/v1/secrets", nil)
	req.Header.Set("User-Agent", "something-else")
	resp, err := NewHardenedHTTPClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if len(got) != 1 || got[0] != UserAgent() || !strings.HasPrefix(got[0], "keyorix-cli/") {
		t.Fatalf("User-Agent = %q, want %q", got, UserAgent())
	}
	if req.Header.Get("User-Agent") != "something-else" {
		t.Fatalf("the transport modified the caller's request")
	}
}
