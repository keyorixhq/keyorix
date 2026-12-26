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
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"testing"

	"github.com/keyorixhq/keyorix/internal/netutil"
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

func FuzzSASTSsrf_fb82e45b2634(f *testing.F) {
	// Seeds: classic SSRF-guard-bypass shapes, not taken from any alert.
	f.Add([]byte("https://169.254.169.254/latest/meta-data/"))
	f.Add([]byte("https://[::1]:443/"))
	f.Add([]byte("https://127.1/"))
	f.Add([]byte("https://100.100.100.200/"))          // Alibaba-style CGNAT IMDS
	f.Add([]byte("https://[64:ff9b::a9fe:a9fe]/"))     // NAT64-encoded 169.254.169.254
	f.Add([]byte("https://[::ffff:169.254.169.254]/")) // IPv4-mapped IPv6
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
		if ip := net.ParseIP(u.Hostname()); ip != nil {
			// Primary oracle target: checked against an INDEPENDENT reference
			// (netutil.IsPrivateOrLinkLocal), never by re-deriving the
			// guard's own internal logic.
			isDisallowedLiteral = netutil.IsPrivateOrLinkLocal(ip)
		}
		nonHTTPSScheme := u.Scheme != "" && u.Scheme != "https"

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
