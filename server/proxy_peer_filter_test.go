// proxy_peer_filter_test.go -- ADR-126 2.7 (answer proxy-peer-filter: enforce):
// in proxy mode a cleartext listener answers only loopback and the peers in
// server.http.trusted_proxies; every other peer is disconnected, counted and
// logged.
package main

import (
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/keyorixhq/keyorix/internal/config"
)

// addrConn is one end of a net.Pipe that reports a chosen peer address.
type addrConn struct {
	net.Conn
	remote net.Addr
	closed bool
}

func (c *addrConn) RemoteAddr() net.Addr { return c.remote }
func (c *addrConn) Close() error         { c.closed = true; return c.Conn.Close() }

// queueListener hands out its queued connections, then net.ErrClosed.
type queueListener struct {
	mu    sync.Mutex
	conns []*addrConn
}

func (l *queueListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.conns) == 0 {
		return nil, net.ErrClosed
	}
	c := l.conns[0]
	l.conns = l.conns[1:]
	return c, nil
}
func (l *queueListener) Close() error   { return nil }
func (l *queueListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4zero, Port: 8080} }

func tcpPeer(ip string) net.Addr { return &net.TCPAddr{IP: net.ParseIP(ip), Port: 40000} }

func pipeConn(t *testing.T, remote net.Addr) *addrConn {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	return &addrConn{Conn: a, remote: remote}
}

func refusedCount(t *testing.T, listener string) float64 {
	t.Helper()
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != "keyorix_proxy_peer_refused_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "listener" && l.GetValue() == listener {
					return m.GetCounter().GetValue()
				}
			}
		}
	}
	return 0
}

// TestPeerFilterListener_AcceptsOnlyProxiesAndLoopback drives Accept with peers
// of every kind: trusted proxies (IPv4, IPv4-mapped on a dual-stack socket,
// IPv6) and loopback are handed to the server; any other peer, and a peer whose
// address is not a TCP address, is closed before the server sees a byte.
func TestPeerFilterListener_AcceptsOnlyProxiesAndLoopback(t *testing.T) {
	allowed, err := config.ProxyPeerPrefixes([]string{"10.0.0.5", "fd00::/8"})
	if err != nil {
		t.Fatal(err)
	}
	peers := []struct {
		addr net.Addr
		ok   bool
	}{
		{tcpPeer("203.0.113.7"), false},
		{tcpPeer("10.0.0.5"), true},
		{tcpPeer("::ffff:10.0.0.5"), true},
		{tcpPeer("10.0.0.6"), false},
		{tcpPeer("127.0.0.1"), true},
		{tcpPeer("127.8.9.10"), true},
		{tcpPeer("::1"), true},
		{tcpPeer("fd00::42"), true},
		{tcpPeer("fe80::1"), false},
		{tcpPeer("::ffff:198.51.100.1"), false},
		{&net.UnixAddr{Name: "/run/x.sock", Net: "unix"}, false},
		{&net.TCPAddr{}, false},
	}
	q := &queueListener{}
	var want []net.Addr
	for _, p := range peers {
		q.conns = append(q.conns, pipeConn(t, p.addr))
		if p.ok {
			want = append(want, p.addr)
		}
	}
	all := append([]*addrConn(nil), q.conns...)
	var logs []string
	l := newPeerFilterListener(q, "http", allowed, func(f string, a ...any) { logs = append(logs, f) })
	before := refusedCount(t, "http")

	var got []net.Addr
	for {
		c, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, c.RemoteAddr())
	}
	if len(got) != len(want) {
		t.Fatalf("accepted %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("accepted %v, want %v", got, want)
		}
	}
	for i, c := range all {
		if c.closed == peers[i].ok {
			t.Errorf("peer %v: closed=%v, want closed=%v", peers[i].addr, c.closed, !peers[i].ok)
		}
	}
	if d := refusedCount(t, "http") - before; d != 6 {
		t.Errorf("keyorix_proxy_peer_refused_total{listener=http} grew by %v, want 6", d)
	}
	if len(logs) == 0 || len(logs) >= 6 {
		t.Errorf("refusals must be logged, rate-limited: got %d lines for 6 refusals", len(logs))
	}
}

// TestPeerFilterListener_LogIsRateLimited: a flood of refused peers produces one
// line per interval, and the next line says how many were not logged.
func TestPeerFilterListener_LogIsRateLimited(t *testing.T) {
	q := &queueListener{}
	for range 50 {
		q.conns = append(q.conns, pipeConn(t, tcpPeer("203.0.113.7")))
	}
	var lines []string
	l := newPeerFilterListener(q, "grpc", nil, func(f string, a ...any) {
		lines = append(lines, strings.TrimSpace(strings.ReplaceAll(f, "%", "")))
		_ = a
	})
	now := time.Unix(1_800_000_000, 0)
	l.now = func() time.Time { return now }
	if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept = %v, want net.ErrClosed after the queue", err)
	}
	if len(lines) != 1 {
		t.Fatalf("50 refusals in the same instant logged %d lines, want 1", len(lines))
	}
	q.conns = append(q.conns, pipeConn(t, tcpPeer("203.0.113.8")))
	now = now.Add(peerFilterLogInterval)
	_, _ = l.Accept()
	if len(lines) != 2 {
		t.Fatalf("after the interval a refusal must be logged again, got %d lines", len(lines))
	}
}

// TestServingListener_ProxyModeFiltersCleartext: startHTTPServer and
// startGRPCServer get their listener from servingListener. In proxy mode a
// cleartext listener is filtered (a loopback client is still served); TLS
// listeners and non-proxy modes are not wrapped; an unusable trusted_proxies
// list refuses to serve and releases the port (fail closed).
func TestServingListener_ProxyModeFiltersCleartext(t *testing.T) {
	proxyCfg := func() *config.Config {
		cfg := &config.Config{}
		cfg.Server.Certificates.Source = config.CertSourceProxy
		cfg.Server.HTTP = config.ServerInstanceConfig{Enabled: true, Host: "127.0.0.1", Port: "0", TrustedProxies: []string{"10.0.0.5"}}
		return cfg
	}

	t.Run("proxy mode, cleartext: filtered, loopback served", func(t *testing.T) {
		cfg := proxyCfg()
		ln, err := servingListener(cfg, "HTTP", cfg.Server.HTTP)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := ln.(*peerFilterListener); !ok {
			t.Fatalf("listener is %T, want *peerFilterListener", ln)
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }), ReadHeaderTimeout: time.Second}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })
		resp, err := http.Get("http://" + ln.Addr().String() + "/")
		if err != nil {
			t.Fatalf("a loopback client must be served in proxy mode: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if string(body) != "ok" {
			t.Fatalf("body %q", body)
		}
	})
	t.Run("proxy mode, gRPC cleartext uses the HTTP trusted_proxies", func(t *testing.T) {
		cfg := proxyCfg()
		cfg.Server.GRPC = config.ServerInstanceConfig{Enabled: true, Host: "127.0.0.1", Port: "0"}
		ln, err := servingListener(cfg, "gRPC", cfg.Server.GRPC)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		if _, ok := ln.(*peerFilterListener); !ok {
			t.Fatalf("listener is %T, want *peerFilterListener", ln)
		}
	})
	t.Run("proxy mode, TLS listener: not filtered", func(t *testing.T) {
		cfg := proxyCfg()
		cfg.Server.HTTP.TLS.Enabled = true
		ln, err := servingListener(cfg, "HTTP", cfg.Server.HTTP)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		if _, ok := ln.(*peerFilterListener); ok {
			t.Fatal("a TLS listener is not the proxy-mode cleartext listener and must not be filtered")
		}
	})
	t.Run("legacy mode: not filtered", func(t *testing.T) {
		cfg := proxyCfg()
		cfg.Server.Certificates.Source = ""
		ln, err := servingListener(cfg, "HTTP", cfg.Server.HTTP)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		if _, ok := ln.(*peerFilterListener); ok {
			t.Fatal("outside proxy mode the listener must not be filtered")
		}
	})
	t.Run("proxy mode, unusable trusted_proxies: refused, port released", func(t *testing.T) {
		for _, proxies := range [][]string{nil, {"0.0.0.0/0"}, {"not-an-ip"}} {
			cfg := proxyCfg()
			probe, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port := probe.Addr().(*net.TCPAddr).Port
			_ = probe.Close()
			cfg.Server.HTTP.Port = strconv.Itoa(port)
			cfg.Server.HTTP.TrustedProxies = proxies
			ln, err := servingListener(cfg, "HTTP", cfg.Server.HTTP)
			if err == nil {
				_ = ln.Close()
				t.Fatalf("trusted_proxies %q: proxy mode must refuse to serve", proxies)
			}
			again, lerr := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
			if lerr != nil {
				t.Fatalf("trusted_proxies %q: the refused listener must release its port: %v", proxies, lerr)
			}
			_ = again.Close()
		}
	})
}
