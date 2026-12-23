package connect

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// S12/S13 (docs/security/egress-inventory.md): the Vault / Azure Key Vault connector address
// reaches the outbound client through three layers: validateConnectorAddressNotLinkLocal
// (literal host), targetGuardRoundTripper (literal host of every request, proxy or not) and
// connectGuardedDialer (every resolved answer, at dial time). Policy tier: link-local only;
// loopback and RFC-1918 are permitted on purpose.
//
// The first test covers URL-text confusion around a literal link-local host. The second
// covers a NAME whose resolver answer is a link-local address in every encoding the resolver
// can return, including a name that spells an address in a non-canonical way (decimal, hex,
// octal: net.ParseIP rejects them, so only the dial-time answer check sees them).
//
// Does NOT verify: a non-canonical spelling that a proxy, rather than this process, resolves
// (documented at targetGuardRoundTripper), the cgo/libc resolver's own handling of those
// spellings, or DNS itself.
var linkLocalURLForms = []struct{ name, addr string }{
	{"userinfo before the real host", "http://public.test@169.254.169.254:8200/"},
	{"userinfo user:pass", "http://u:p@169.254.169.254/"},
	{"upper-case scheme", "HTTP://169.254.169.254/"},
	{"mixed-case scheme https", "HtTpS://169.254.169.254:8200"},
	{"fragment after the host", "http://169.254.169.254#@public.test/"},
	{"query after the host", "http://169.254.169.254?@public.test/"},
	{"IPv4-mapped dotted", "http://[::ffff:169.254.169.254]/"},
	{"IPv4-mapped hex", "http://[::ffff:a9fe:a9fe]/"},
	{"NAT64 local-use", "http://[64:ff9b:1::a9fe:a9fe]/"},
	{"6to4 embedded", "http://[2002:a9fe:a9fe::1]/"},
	{"IPv6 link-local", "http://[fe80::1]:8200/"},
	{"AWS-style port", "http://169.254.169.254:80/latest/meta-data/"},
}

func TestConnectorAddress_LiteralLinkLocalInURLConfusionForms(t *testing.T) {
	for _, c := range linkLocalURLForms {
		t.Run("validator/"+c.name, func(t *testing.T) {
			if err := validateConnectorAddressNotLinkLocal("vault", c.addr); err == nil {
				t.Fatalf("ACCEPTED: %q accepted by validateConnectorAddressNotLinkLocal", c.addr)
			}
		})
		t.Run("roundtripper/"+c.name, func(t *testing.T) {
			var reached bool
			rt := targetGuardRoundTripper{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				reached = true
				return nil, net.ErrClosed
			})}
			req, err := http.NewRequest(http.MethodGet, c.addr, nil)
			if err != nil {
				return // the request cannot even be built: refused earlier
			}
			_, _ = rt.RoundTrip(req)
			if reached {
				t.Fatalf("ACCEPTED: a request to %q reached the inner transport", c.addr)
			}
		})
	}
	// Control: the host after the '@' is what is judged, so a link-local NAME in the
	// userinfo of a public host is not an SSRF target and must not be over-blocked.
	for _, a := range []string{"http://169.254.169.254@public.test/", "https://10.0.0.5:8200", "http://127.0.0.1:8200", "https://vault.example.com"} {
		if err := validateConnectorAddressNotLinkLocal("vault", a); err != nil {
			t.Errorf("OVER-BLOCK: %q refused: %v", a, err)
		}
	}
}

func TestConnectGuardedDialer_NameResolvingToLinkLocalEncodings(t *testing.T) {
	names := []string{
		"metadata.hostile.test",
		"METADATA.Hostile.Test.", // trailing dot, mixed case
		"2852039166",             // decimal spelling of 169.254.169.254
		"0xa9fea9fe",             // hex
		"0251.0376.0251.0376",    // octal dotted
		"169.254.43518",          // short form
	}
	answers := []struct {
		name, ip string
		refuse   bool
	}{
		{"IMDS", "169.254.169.254", true},
		{"IPv4-mapped IMDS", "::ffff:169.254.169.254", true},
		{"NAT64 IMDS", "64:ff9b::a9fe:a9fe", true},
		{"IPv4-compatible IMDS", "::a9fe:a9fe", true},
		{"IPv6 link-local", "fe80::1", true},
		{"loopback (permitted by this tier)", "127.0.0.1", false},
		{"RFC-1918 (permitted by this tier)", "10.0.0.5", false},
		{"public", "203.0.113.9", false},
	}
	for _, n := range names {
		for _, a := range answers {
			t.Run(n+"/"+a.name, func(t *testing.T) {
				d := connectGuardedDialer()
				d.Resolve = func(_ context.Context, host string) ([]net.IPAddr, error) {
					if host != n {
						t.Errorf("resolver asked for %q, want the name as given %q", host, n)
					}
					return []net.IPAddr{{IP: net.ParseIP(a.ip)}}, nil
				}
				ctx, cancel := context.WithCancel(context.Background())
				cancel() // no socket: a permitted answer ends in a context error
				conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(n, "8200"))
				if conn != nil {
					_ = conn.Close()
					t.Fatal("connected despite a cancelled context")
				}
				refused := err != nil && strings.Contains(err.Error(), "disallowed address")
				if refused != a.refuse {
					t.Fatalf("name %q -> %s: refused=%v want %v (err=%v)", n, a.ip, refused, a.refuse, err)
				}
			})
		}
	}
}

// Red proof: the same forms turn red on the validators one is tempted to write.
func TestConnectorAddress_URLConfusionFormsRedOnPlantedValidators(t *testing.T) {
	plants := map[string]func(string) error{
		"prefix on the raw text": func(a string) error {
			if strings.HasPrefix(a, "http://169.254.") || strings.HasPrefix(a, "https://169.254.") {
				return errors.New("refused")
			}
			return nil
		},
		"url.Parse Host compared as a string, no embedded-IPv4 decode": func(a string) error {
			u, err := url.Parse(a)
			if err == nil && strings.HasPrefix(u.Hostname(), "169.254.") {
				return errors.New("refused")
			}
			return nil
		},
		"accept everything": func(string) error { return nil },
	}
	for name, v := range plants {
		red := false
		for _, c := range linkLocalURLForms {
			if v(c.addr) == nil {
				red = true
			}
		}
		if !red {
			t.Errorf("planted validator %q passed every form", name)
		}
	}
}
