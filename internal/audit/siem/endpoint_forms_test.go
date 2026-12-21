package siem

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/egressref"
)

// S05 (docs/security/egress-inventory.md): the SIEM endpoint is operator-supplied (O), but it
// is the same policy as the webhook tier and had no URL-form tests at all. Two properties:
//
//  1. plaintext http is allowed only to a loopback host, whatever spelling the URL uses
//     (construction-time RequireTLS on the parsed hostname). A spelling url.Parse itself
//     rejects is allowed to pass construction (documented at newForwarder) only if send then
//     fails before the resolver or the network is touched: the effect is asserted.
//  2. a name that resolves to a webhook-tier-disallowed address in any encoding is refused at
//     dial time, with the exact name given (case, trailing dot, non-canonical numeric).
//
// Does NOT verify: a real resolver, an egress proxy (the dial then targets the proxy), the
// loopback-permitted policy being right (it is a documented tier choice), or redirects.
func TestNewForwarder_PlaintextOnlyToLoopbackAcrossURLForms(t *testing.T) {
	orig := dialResolve
	defer func() { dialResolve = orig }()
	var lookups atomic.Int32
	dialResolve = func(context.Context, string) ([]net.IPAddr, error) {
		lookups.Add(1)
		return []net.IPAddr{{IP: net.ParseIP("10.0.0.9")}}, nil // private: nothing can leave the host
	}
	for _, f := range egressref.PlaintextNonLoopback {
		t.Run(f.Name, func(t *testing.T) {
			lookups.Store(0)
			fw, err := newForwarder(Config{Enabled: true, Provider: ProviderWebhook, Endpoint: f.URL}, defaultBaseBackoff)
			if err != nil {
				return // refused at construction
			}
			t.Cleanup(fw.Close)
			if _, perr := url.Parse(f.URL); perr == nil {
				t.Fatalf("ACCEPTED: plaintext endpoint %q accepted at construction although it parses", f.URL)
			}
			if _, serr := fw.send(context.Background(), sampleEvent()); serr == nil {
				t.Fatalf("ACCEPTED: send to unparsable endpoint %q succeeded", f.URL)
			}
			if n := lookups.Load(); n != 0 {
				t.Fatalf("unparsable endpoint %q reached the resolver %d time(s)", f.URL, n)
			}
		})
	}
	for _, f := range egressref.HTTPSOK {
		t.Run("https control/"+f.Name, func(t *testing.T) {
			fw, err := newForwarder(Config{Enabled: true, Provider: ProviderWebhook, Endpoint: f.URL}, defaultBaseBackoff)
			if err != nil {
				t.Fatalf("OVER-BLOCK: %q refused: %v", f.URL, err)
			}
			fw.Close()
		})
	}
}

func TestSIEMDial_NameResolvingToDisallowedEncodings(t *testing.T) {
	orig := dialResolve
	defer func() { dialResolve = orig }()
	names := []string{"collector.hostile.test", "Collector.Hostile.TEST.", "2130706433", "0x7f000001", "0177.0.0.1", "127.1", "2852039166"}
	answers := []struct {
		name, ip string
		refuse   bool
	}{
		{"IMDS", "169.254.169.254", true},
		{"IPv4-mapped IMDS", "::ffff:169.254.169.254", true},
		{"IPv4-mapped RFC-1918", "::ffff:10.0.0.1", true},
		{"NAT64 IMDS", "64:ff9b::a9fe:a9fe", true},
		{"IPv4-compatible RFC-1918", "::a00:1", true},
		{"6to4 IMDS", "2002:a9fe:a9fe::1", true},
		{"unspecified", "0.0.0.0", true},
		{"CGNAT (Alibaba IMDS)", "100.100.100.200", true},
		{"ULA", "fd00::1", true},
		{"loopback (permitted by this tier)", "127.0.0.1", false},
		{"IPv4-mapped loopback (permitted)", "::ffff:127.0.0.1", false},
		{"public", "203.0.113.9", false},
		{"public then IMDS", "203.0.113.9,169.254.169.254", true},
	}
	for _, n := range names {
		for _, a := range answers {
			t.Run(n+"/"+a.name, func(t *testing.T) {
				dialResolve = func(_ context.Context, host string) ([]net.IPAddr, error) {
					if host != n {
						t.Errorf("resolver asked for %q, want %q", host, n)
					}
					var out []net.IPAddr
					for s := range strings.SplitSeq(a.ip, ",") {
						out = append(out, net.IPAddr{IP: net.ParseIP(s)})
					}
					return out, nil
				}
				fw, err := newForwarder(Config{Enabled: true, Provider: ProviderWebhook, Endpoint: "https://x.test/"}, defaultBaseBackoff)
				if err != nil {
					t.Fatal(err)
				}
				defer fw.Close()
				ctx, cancel := context.WithCancel(context.Background())
				cancel() // no socket: a permitted answer ends in a context error
				tr, ok := fw.client.Transport.(*http.Transport)
				if !ok || tr.DialContext == nil {
					t.Fatalf("the forwarder's transport is %T with no guarded DialContext", fw.client.Transport)
				}
				conn, derr := tr.DialContext(ctx, "tcp", net.JoinHostPort(n, "443"))
				if conn != nil {
					_ = conn.Close()
					t.Fatal("connected despite a cancelled context")
				}
				refused := derr != nil && strings.Contains(derr.Error(), "disallowed address")
				if refused != a.refuse {
					t.Fatalf("name %q -> %s: refused=%v want %v (err=%v)", n, a.ip, refused, a.refuse, derr)
				}
			})
		}
	}
}
