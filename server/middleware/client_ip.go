package middleware

import (
	"context"
	"net"
	"net/http"
	"slices"
	"strings"

	"github.com/keyorixhq/keyorix/internal/core/rules"
)

// The forwarding headers a trusted proxy may set, in order of preference, are
// X-Forwarded-For (a comma-separated client→proxy chain; leftmost is the originating
// client) and X-Real-IP (a single address) — both read directly in clientIPFromRequest.

// ClientIP returns a middleware that derives the real client IP and rewrites
// r.RemoteAddr, but ONLY honors forwarding headers when the immediate TCP peer is a
// configured trusted proxy. This replaces chi's middleware.RealIP, which trusts the
// header unconditionally — letting any client spoof its source IP and so defeat the
// per-IP login/MFA brute-force rate limiter that keys on r.RemoteAddr.
//
// trustedProxies is a list of CIDRs or bare IPs (the ingress/load-balancer addresses).
// When it is empty, forwarding headers are ignored entirely and the real TCP peer is
// always used — the safe default for a directly-exposed server. When the peer is NOT a
// trusted proxy, headers are likewise ignored. Only when the peer IS trusted do we walk
// the X-Forwarded-For chain from the right and take the first hop that is not itself a
// trusted proxy (the address the trusted edge actually saw), so an attacker cannot
// prepend a spoofed entry to claim an arbitrary client IP.
//
// The same trust decision also governs X-Forwarded-Proto: when the TCP peer is a
// trusted proxy that says the client connected over https, the request is marked
// (ForwardedHTTPSFromTrustedProxy) so SecurityHeaders can send HSTS behind a
// TLS-terminating load balancer. The mark is taken here, before r.RemoteAddr is
// rewritten to the client, because afterwards the proxy's address is gone.
func ClientIP(trustedProxies []string) func(http.Handler) http.Handler {
	nets := parseCIDRs(trustedProxies)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if peerIsTrustedProxy(r, nets) && forwardedProtoIsHTTPS(r) {
				r = r.WithContext(context.WithValue(r.Context(), forwardedHTTPSKey{}, true))
			}
			if ip := clientIPFromRequest(r, nets); ip != "" {
				r.RemoteAddr = ip
			}
			next.ServeHTTP(w, r)
		})
	}
}

type forwardedHTTPSKey struct{}

// ForwardedHTTPSFromTrustedProxy reports whether ClientIP saw this request arrive
// from a configured trusted proxy carrying X-Forwarded-Proto: https. It is false
// when ClientIP is not in the chain, when no trusted proxies are configured, when
// the peer is not trusted (a client forging the header directly), and when the
// trusted proxy says http.
func ForwardedHTTPSFromTrustedProxy(r *http.Request) bool {
	v, _ := r.Context().Value(forwardedHTTPSKey{}).(bool)
	return v
}

// RequestIsHTTPS is the ONE "this request reached the client over TLS" decision:
// this process terminates TLS (tlsEnabled, or r.TLS set), or ClientIP marked the
// request as coming from a configured trusted proxy that says X-Forwarded-Proto:
// https. It drives both Strict-Transport-Security and the Secure attribute of every
// cookie the server sets, so the two can never disagree. It reads only the TLS
// state and the ClientIP mark, never a raw X-Forwarded-Proto header, so an untrusted
// peer forging the header changes nothing. Handlers call it once per request.
func RequestIsHTTPS(r *http.Request, tlsEnabled bool) bool {
	return tlsEnabled || r.TLS != nil || ForwardedHTTPSFromTrustedProxy(r)
}

// forwardedProtoIsHTTPS reads the scheme the immediate (trusted) proxy reported.
// Like X-Real-IP below, it takes the LAST value: a proxy that appends its own
// X-Forwarded-Proto (a second header line or a ", https" suffix) rather than
// overwriting a client-supplied one leaves the client's value first and its own
// last. Anything other than exactly "https" (case-insensitive) is not https, so a
// chain whose inner hop reports http fails closed to no HSTS.
func forwardedProtoIsHTTPS(r *http.Request) bool {
	parts := strings.Split(strings.Join(r.Header.Values("X-Forwarded-Proto"), ","), ",")
	for _, part := range slices.Backward(parts) {
		if p := strings.TrimSpace(part); p != "" {
			return strings.EqualFold(p, "https")
		}
	}
	return false
}

// peerIsTrustedProxy reports whether the request's immediate TCP peer is one of the
// configured trusted proxies. With none configured, nothing is trusted.
func peerIsTrustedProxy(r *http.Request, trusted []*net.IPNet) bool {
	return len(trusted) > 0 && ipInAny(hostOnly(r.RemoteAddr), trusted)
}

// clientIPFromRequest returns the IP to attribute the request to, or "" to leave
// r.RemoteAddr unchanged. It trusts forwarding headers only when the peer is trusted.
func clientIPFromRequest(r *http.Request, trusted []*net.IPNet) string {
	if !peerIsTrustedProxy(r, trusted) {
		return "" // no trusted proxy in front (or none configured) → keep the TCP peer
	}
	// Prefer X-Forwarded-For: walk it right→left and return the first address that is NOT
	// a trusted proxy — the client as seen by the trusted edge. Stopping at the first
	// untrusted hop from the right means a spoofed leftmost (client-prepended) entry is
	// ignored, so the client cannot claim an arbitrary source IP.
	//
	// r.Header.Get returns only the FIRST occurrence of a header name; net/http does not
	// fold duplicate header lines for arbitrary headers the way RFC 7230 §3.2.2 requires
	// recipients to. Most proxies comma-fold X-Forwarded-For into a single header line, but
	// one that instead appends its own hop via Header.Add (a second, separate line) would
	// have its trusted hop silently dropped by Get, leaving only the attacker-controlled
	// line. Use Header.Values and join every occurrence with "," first, so the walk below
	// always sees the full chain regardless of how the proxy emitted it.
	if xff := strings.TrimSpace(strings.Join(r.Header.Values("X-Forwarded-For"), ",")); xff != "" {
		parts := strings.Split(xff, ",")
		for _, part := range slices.Backward(parts) {
			hop := strings.TrimSpace(part)
			if hop == "" || net.ParseIP(hop) == nil {
				continue
			}
			if !ipInAny(hop, trusted) {
				return hop
			}
		}
		return "" // XFF present but only trusted hops — nothing client-attributable
	}
	// Only when X-Forwarded-For is absent do we fall back to X-Real-IP. X-Real-IP carries
	// no chain, so its anti-spoof guarantee depends entirely on the trusted proxy
	// OVERWRITING it (not passing a client-supplied value through). Preferring the XFF
	// walk above avoids trusting a possibly-passed-through X-Real-IP whenever XFF exists.
	//
	// X-Real-IP is a single-address header, not a comma-separated list, so unlike XFF we
	// can't join multiple occurrences and parse the result as one IP. But it's subject to
	// the same Header.Get first-occurrence pitfall: a trusted proxy that appends its own
	// X-Real-IP via Header.Add (rather than overwriting a client-supplied one) leaves its
	// trusted value as the LAST header line, with the client's own value first. Walk the
	// occurrences from the last back to the first and take the first one that parses as a
	// valid IP, so the proxy-appended hop wins over anything the client sent.
	//
	// If that value is itself a trusted proxy, nothing client-attributable is left (#4520):
	// a trusted proxy's own address is never the client, and the earlier occurrences are
	// not a chain but client-suppliable values, so we do not walk past it either.
	xriValues := r.Header.Values("X-Real-IP")
	for _, xriValue := range slices.Backward(xriValues) {
		if xri := strings.TrimSpace(xriValue); xri != "" && net.ParseIP(xri) != nil {
			if ipInAny(xri, trusted) {
				return ""
			}
			return xri
		}
	}
	return ""
}

func parseCIDRs(entries []string) []*net.IPNet {
	nets := make([]*net.IPNet, 0, len(entries))
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if !strings.Contains(e, "/") {
			// A bare IP — treat as a /32 (v4) or /128 (v6). The CIDR is built from the
			// parsed address, not the input text: an IPv4-mapped entry written in IPv6
			// form ("::ffff:1.2.3.4") has To4() != nil, and "::ffff:1.2.3.4/32" would
			// parse as the IPv6 network ::/32 (#4520).
			if ip := net.ParseIP(e); ip != nil {
				if ip4 := ip.To4(); ip4 != nil {
					e = ip4.String() + "/32"
				} else {
					e = ip.String() + "/128"
				}
			}
		}
		// An explicit IPv4-mapped prefix has the same trap: "::ffff:1.2.3.4/32" and
		// "::ffff:10.0.0.0/8" parse as ::/32 and ::/8, which trust ::1 and not the
		// intended proxy (#4520). Mapped /N with N <= 32 becomes the IPv4 network;
		// 33..95 has no IPv4 meaning and is dropped (fail closed: untrusted).
		canon, err := rules.NormalizeIPv4MappedCIDR(e)
		if err != nil {
			continue
		}
		if _, n, err := net.ParseCIDR(canon); err == nil {
			nets = append(nets, n)
		}
	}
	return nets
}

func ipInAny(ipStr string, nets []*net.IPNet) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// hostOnly strips the :port from a host:port (or returns the input if there's no port).
func hostOnly(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

// ParseTrustedProxies parses a trusted_proxies list (CIDRs or bare IPs) the way
// ClientIP does, so the gRPC server applies the same rule (F-066-1).
func ParseTrustedProxies(entries []string) []*net.IPNet {
	return parseCIDRs(entries)
}

// ClientIPForPeer applies the ClientIP rule to a non-HTTP call: peerAddr is the
// TCP peer ("host:port"), xff and xRealIP the forwarding values the call carried
// (gRPC metadata x-forwarded-for / x-real-ip). It returns the client IP to
// attribute the call to, or "" to keep the TCP peer: forwarding values count
// only when the peer is in trusted.
func ClientIPForPeer(peerAddr string, xff, xRealIP []string, trusted []*net.IPNet) string {
	r := &http.Request{RemoteAddr: peerAddr, Header: http.Header{}}
	for _, v := range xff {
		r.Header.Add("X-Forwarded-For", v)
	}
	for _, v := range xRealIP {
		r.Header.Add("X-Real-IP", v)
	}
	return clientIPFromRequest(r, trusted)
}
