// proxy_peer_filter.go -- ADR-126 2.7 (answer adr126-proxy-peer-filter a): with
// server.certificates.source: proxy a listener without TLS answers only TCP
// peers in server.http.trusted_proxies and loopback (health checks). Any other
// peer is disconnected before the server reads a byte, counted
// (keyorix_proxy_peer_refused_total) and logged. In a container the bind address
// is always 0.0.0.0, so this filter, not the bind address, is what keeps
// cleartext between the proxy and the server.
package main

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/tlsmetrics"
)

// peerFilterLogInterval bounds the refusal log to one line per interval, so a
// client hammering the port cannot flood the log; the next line carries the
// count of refusals it did not log.
const peerFilterLogInterval = 10 * time.Second

// servingListener binds a listener (bindListener) and, for a cleartext listener
// in proxy mode, wraps it in the peer filter. name is "HTTP" or "gRPC". A
// trusted_proxies list the filter cannot use refuses to serve (fail closed) and
// releases the port.
func servingListener(cfg *config.Config, name string, inst config.ServerInstanceConfig) (net.Listener, error) {
	ln, err := bindListener(inst)
	if err != nil {
		return nil, err
	}
	if cfg.Server.Certificates.Source != config.CertSourceProxy || inst.TLS.Enabled {
		return ln, nil
	}
	allowed, err := config.ProxyPeerPrefixes(cfg.Server.HTTP.TrustedProxies)
	if err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("proxy mode: %w", err)
	}
	nets := make([]string, len(allowed))
	for i, p := range allowed {
		nets[i] = p.String()
	}
	log.Printf("%s listener (proxy mode, cleartext): answering only loopback and server.http.trusted_proxies (%s); every other peer is disconnected", name, strings.Join(nets, ", "))
	label := tlsmetrics.HTTP
	if name == "gRPC" {
		label = tlsmetrics.GRPC
	}
	return newPeerFilterListener(ln, label, allowed, log.Printf), nil
}

type peerFilterListener struct {
	net.Listener
	label   string // tlsmetrics.HTTP or tlsmetrics.GRPC
	allowed []netip.Prefix
	logf    func(string, ...any)
	now     func() time.Time

	mu         sync.Mutex
	lastLog    time.Time
	suppressed int
}

func newPeerFilterListener(ln net.Listener, label string, allowed []netip.Prefix, logf func(string, ...any)) *peerFilterListener {
	return &peerFilterListener{Listener: ln, label: label, allowed: allowed, logf: logf, now: time.Now}
}

// Accept returns the next connection from an allowed peer and closes every
// other one. Errors from the wrapped listener are returned unchanged.
func (l *peerFilterListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.permits(c.RemoteAddr()) {
			return c, nil
		}
		_ = c.Close()
		l.refused(c.RemoteAddr())
	}
}

// permits reports whether the peer is loopback or inside a trusted proxy
// network. A peer whose address is not an IP of a TCP connection is refused.
func (l *peerFilterListener) permits(a net.Addr) bool {
	tcp, ok := a.(*net.TCPAddr)
	if !ok {
		return false
	}
	ip, ok := netip.AddrFromSlice(tcp.IP)
	if !ok {
		return false
	}
	ip = ip.Unmap() // an IPv4 peer on a dual-stack socket arrives as ::ffff:a.b.c.d
	if ip.IsLoopback() {
		return true
	}
	for _, p := range l.allowed {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (l *peerFilterListener) refused(a net.Addr) {
	tlsmetrics.ProxyPeerRefused(l.label)
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if !l.lastLog.IsZero() && now.Sub(l.lastLog) < peerFilterLogInterval {
		l.suppressed++
		return
	}
	l.logf("WARNING: %s listener (proxy mode): closed a cleartext connection from %s: it is neither loopback nor in server.http.trusted_proxies (%d more refused since the last line). If this is your proxy, add its address to trusted_proxies; otherwise a client is trying to reach the server around the proxy.",
		strings.ToUpper(l.label), a, l.suppressed)
	l.lastLog = now
	l.suppressed = 0
}
