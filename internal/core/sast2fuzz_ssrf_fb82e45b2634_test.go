// sast2fuzz-derived harness (alert fb82e45b2634, promoted from the generated
// skeleton — see tools/sast2fuzz). Drives the actual sink (postJSONToURL's
// client.Post call, line 288) with a *KeyorixCore whose injected httpClient
// deliberately bypasses escalationTransport's dial-time guard (the exact
// scenario validateWebhookSendTimeURL exists to cover: "a stored URL is
// refused even when a caller supplied its own *http.Client that bypasses the
// dial guard" -- see the doc comment on validateWebhookSendTimeURL). The
// injected transport never dials a real socket and records whether it was
// invoked at all, so the oracle can tell "the guard rejected this before any
// network attempt" apart from "the attempt was made and then failed" -- the
// mock transport error alone cannot distinguish those.
//
// Reach:
//
//	go test ./internal/core -run '^FuzzSASTSsrf_fb82e45b2634$/' -coverpkg=./internal/core -coverprofile=FuzzSASTSsrf_fb82e45b2634.cover
//	go run ./tools/sast2fuzz/cmd/sast2fuzz classify -manifest MANIFEST.tsv -cover FuzzSASTSsrf_fb82e45b2634.cover -log fuzz.log
//
//sast2fuzz:beacon id=fb82e45b2634 kind=ssrf file=internal/core/alert_escalation.go line=288 rules=codeql:go/keyorix-ssrf-unvalidated-outbound-request
package core

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"testing"
)

// recordingNoNetworkRoundTripper never dials a real socket -- every request
// fails immediately -- and records whether it was invoked, so the fuzz
// oracle can assert "the guard refused this before any send attempt" rather
// than relying on the (always-present) transport error to mean anything.
type recordingNoNetworkRoundTripper struct{ called *bool }

func (r recordingNoNetworkRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	*r.called = true
	return nil, errors.New("sast2fuzz harness: no real network reachable from this test")
}

// sast2fuzzRefDisallowed is the oracle's own disallow table. It is written out
// by hand and deliberately does NOT call netutil: the guard's predicate
// (isChannelDisallowedIP) is netutil.IsPrivateOrLinkLocal, so an oracle built on
// it would change together with the guard and never notice a regression in
// netutil.privateNetworkCIDRs or netutil.embeddedIPv4. With this table a dropped
// range or a wrong decode offset on either side makes the two disagree.
var sast2fuzzRefDisallowed = func() []*net.IPNet {
	var nets []*net.IPNet
	for _, c := range []string{ // NOSONAR -- the SSRF blocklist ranges themselves, hardcoded on purpose as the independent reference
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
		"::1/128", "::/128", "fc00::/7", "fe80::/10",
	} {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(err)
		}
		nets = append(nets, n)
	}
	return nets
}()

// sast2fuzzRefIsDisallowed reports whether ip, or the IPv4 address an IPv6
// address embeds (NAT64 64:ff9b::/96, NAT64 local-use 64:ff9b:1::/96,
// IPv4-compatible ::/96, 6to4 2002::/16, Teredo 2001::/32 with the XOR), is in
// the table. IPv4-mapped addresses are folded by net.IPNet.Contains itself.
// The decode offsets were checked against netutil.embeddedIPv4 so both sides
// agree on today's tree.
func sast2fuzzRefIsDisallowed(ip net.IP) bool {
	cands := []net.IP{ip}
	if v6 := ip.To16(); v6 != nil && ip.To4() == nil {
		switch {
		case bytes.HasPrefix(v6, []byte{0x20, 0x01, 0x00, 0x00}): // Teredo: client IPv4 is XORed
			cands = append(cands, net.IP{^v6[12], ^v6[13], ^v6[14], ^v6[15]})
		case v6[0] == 0x20 && v6[1] == 0x02: // 6to4: IPv4 in bytes 2..5
			cands = append(cands, net.IP(v6[2:6]))
		case bytes.HasPrefix(v6, []byte{0x00, 0x64, 0xff, 0x9b, 0x00, 0x01, 0, 0, 0, 0, 0, 0}): // NAT64 local-use /96
			cands = append(cands, net.IP(v6[12:16]))
		case bytes.HasPrefix(v6, []byte{0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0}): // NAT64 well-known /96
			cands = append(cands, net.IP(v6[12:16]))
		case bytes.HasPrefix(v6, make([]byte, 12)): // IPv4-compatible ::a.b.c.d
			cands = append(cands, net.IP(v6[12:16]))
		}
	}
	for _, c := range cands {
		for _, n := range sast2fuzzRefDisallowed {
			if n.Contains(c) {
				return true
			}
		}
	}
	return false
}

func FuzzSASTSsrf_fb82e45b2634(f *testing.F) {
	// Seeds: classic SSRF-guard-bypass shapes, not taken from any alert.
	f.Add([]byte("https://169.254.169.254/latest/meta-data/"))
	f.Add([]byte("https://[::1]:443/"))
	f.Add([]byte("https://127.1/"))
	f.Add([]byte("https://100.100.100.200/"))               // Alibaba-style CGNAT IMDS
	f.Add([]byte("https://[64:ff9b::a9fe:a9fe]/"))          // NAT64-encoded 169.254.169.254
	f.Add([]byte("https://[::ffff:169.254.169.254]/"))      // IPv4-mapped IPv6
	f.Add([]byte("https://[fe80::1%25eth0]/"))              // zoned link-local (REVIEW-6160 LOW)
	f.Add([]byte("https://[::1%25lo]/"))                    // zoned loopback
	f.Add([]byte("https://[::ffff:127.0.0.1%25lo]:8443/x")) // zoned IPv4-mapped loopback, with a port
	f.Add([]byte("https://[64:ff9b::a9fe:a9fe%25eth0]/"))   // zoned NAT64-encoded IMDS
	f.Add([]byte("https://0.0.0.0/"))
	f.Add([]byte("http://169.254.169.254/"))         // non-https + private: two reasons to reject
	f.Add([]byte("https://u@evil@169.254.169.254/")) // userinfo trick, still an IP-literal host
	f.Add([]byte("ftp://example.com/"))
	f.Add([]byte("https://example.com/webhook")) // benign: drives the real sink line
	f.Add([]byte(""))
	f.Add([]byte("not a url at all \x00\xff"))

	f.Fuzz(func(t *testing.T, p0 []byte) {
		raw := string(p0)
		u, perr := url.Parse(raw)
		if perr != nil {
			return // not parseable as a URL at all; nothing to assert
		}

		isDisallowedLiteral := false
		// The zone of an RFC 4007 literal ("fe80::1%eth0", "[fe80::1%25eth0]" in a
		// URL) is dropped by net/netip (ParseAddr, then WithZone("")), not by a hand cut
		// and not through netutil, so the oracle shares no parsing code with the guard's
		// own netutil.ParseHostIP (REVIEW-6160 LOW, CORE-AUTHZ-LOWS-1).
		if addr, err := netip.ParseAddr(u.Hostname()); err == nil {
			// Checked against the in-file table above, which does not call
			// netutil, so a regression inside the guard's own predicate shows up
			// as a disagreement.
			isDisallowedLiteral = sast2fuzzRefIsDisallowed(net.IP(addr.WithZone("").AsSlice()))
		}
		nonHTTPSScheme := u.Scheme != "https"

		called := false
		core := &KeyorixCore{httpClient: &http.Client{Transport: recordingNoNetworkRoundTripper{called: &called}}}
		_ = core.postJSONToURL(context.Background(), raw, map[string]string{"k": "v"})

		if isDisallowedLiteral && called {
			t.Fatalf("sast2fuzz-oracle alert=fb82e45b2634: postJSONToURL attempted to send to an IP-literal private/link-local/loopback/CGNAT/NAT64 target %q (host %s) -- the guard let it through", raw, u.Hostname())
		}
		if nonHTTPSScheme && called {
			t.Fatalf("sast2fuzz-oracle alert=fb82e45b2634: postJSONToURL attempted to send with non-https scheme %q in %q -- the guard let it through", u.Scheme, raw)
		}
	})
}
