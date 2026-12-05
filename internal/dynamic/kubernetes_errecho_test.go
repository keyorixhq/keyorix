package dynamic

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// KFZ-2026-191 (ERR-ECHO-4/5): bytes the Kubernetes API server chose must not reach the
// errors the minter returns (rule #4062).
func TestRealK8sMinter_ErrorsNeverEchoServerBytes(t *testing.T) {
	const canary = "CANARYPROBE"
	const numCanary = "314159265358979"

	rawServer := func(t *testing.T, reply string) string {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				buf := make([]byte, 4096)
				_, _ = c.Read(buf)
				_, _ = c.Write([]byte(reply))
				_ = c.Close()
			}
		}()
		return "http://" + ln.Addr().String()
	}
	handler := func(h http.HandlerFunc) string {
		srv := httptest.NewServer(h)
		t.Cleanup(srv.Close)
		return srv.URL
	}
	cases := []struct {
		name string
		host func() string
	}{
		{"redirect Location host", func() string {
			return handler(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", "http://"+canary+".example/?q="+canary)
				w.WriteHeader(http.StatusFound)
			})
		}},
		{"malformed status line", func() string { return rawServer(t, "HTTP/1.1 "+canary+" OK\r\n\r\n") }},
		{"malformed response head", func() string { return rawServer(t, canary+"\r\n\r\n") }},
		{"numeric literal of the wrong type in the body", func() string {
			return handler(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"status":{"token":` + numCanary + `.5},"data":` + numCanary + `.5}`))
			})
		}},
	}
	for _, tc := range cases {
		m := func() *realK8sMinter {
			return &realK8sMinter{host: tc.host(), token: "t", hc: &http.Client{Timeout: 5 * time.Second, CheckRedirect: refuseRedirect}}
		}
		check := func(t *testing.T, err error) {
			t.Helper()
			if err == nil {
				t.Fatal("expected an error")
			}
			if s := err.Error(); strings.Contains(s, canary) || strings.Contains(s, numCanary) {
				t.Fatalf("server bytes reached the error (#4062): %v", err)
			}
		}
		t.Run(tc.name+"/mintToken", func(t *testing.T) {
			_, _, err := m().mintToken(context.Background(), "ns", "sa", nil, time.Hour, nil)
			check(t, err)
		})
		t.Run(tc.name+"/createBoundSecret", func(t *testing.T) {
			_, err := m().createBoundSecret(context.Background(), "ns", "name")
			check(t, err)
		})
		t.Run(tc.name+"/deleteBoundSecret", func(t *testing.T) {
			err := m().deleteBoundSecret(context.Background(), "ns", "name")
			if err == nil && strings.HasPrefix(tc.name, "numeric") {
				return // a 2xx delete reads no body, so there is nothing to decode
			}
			check(t, err)
		})
	}
}
