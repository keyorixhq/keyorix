package connect

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// KFZ-2026-191 (ERR-ECHO-4/5): bytes the Vault server chose must not reach the errors the
// connector returns (rule #4062). Each row puts a canary in one server-controlled position.
func TestVaultConnector_ErrorsNeverEchoServerBytes(t *testing.T) {
	const canary = "CANARYPROBE"
	const numCanary = "314159265358979" // a numeric literal: json.UnmarshalTypeError echoes it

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
		addr func() string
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
				_, _ = w.Write([]byte(`{"data":{"ttl":` + numCanary + `.5,"path":` + numCanary + `.5}}`))
			})
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name+"/CheckTokenTTL", func(t *testing.T) {
			c := NewVaultConnector("v", tc.addr(), "tok", nil)
			_, _, err := c.CheckTokenTTL(context.Background())
			if err == nil {
				t.Fatal("expected an error")
			}
			if s := err.Error(); strings.Contains(s, canary) || strings.Contains(s, numCanary) {
				t.Fatalf("server bytes reached the error (#4062): %v", err)
			}
		})
		t.Run(tc.name+"/GetSecret", func(t *testing.T) {
			c := NewVaultConnector("v", tc.addr(), "tok", nil)
			_, err := c.GetSecret(context.Background(), "secret/app")
			if err == nil {
				t.Fatal("expected an error")
			}
			if s := err.Error(); strings.Contains(s, canary) || strings.Contains(s, numCanary) {
				t.Fatalf("server bytes reached the error (#4062): %v", err)
			}
		})
	}
}
