package apiclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/cli/internal/apiclient/testpki"
)

// ADR-126 2.4: first-login trust comes only from an out-of-band CA fingerprint or a CA
// file; there is no trust-on-first-use path. These tests pin that for the apiclient half
// (the handshake, the pin, the changed-CA error and the refusal text).

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"ok":true}`)) })
}

func mustParseFP(t *testing.T, s string) [sha256.Size]byte {
	t.Helper()
	fp, err := ParseCAFingerprint(s)
	if err != nil {
		t.Fatalf("ParseCAFingerprint(%q): %v", s, err)
	}
	return fp
}

func TestParseCAFingerprint_Forms(t *testing.T) {
	p := testpki.New(t, "a", "127.0.0.1")
	banner := testpki.Fingerprint(p.Root.Raw) // SHA256:3F:9A:...
	sum := sha256.Sum256(p.Root.Raw)
	plain := hex.EncodeToString(sum[:])

	for _, s := range []string{banner, strings.ToLower(banner), "SHA256:" + plain, "sha256:" + strings.ToUpper(plain), "  " + banner + "\n"} {
		if got := mustParseFP(t, s); got != sum {
			t.Errorf("ParseCAFingerprint(%q) = %x, want %x", s, got, sum)
		}
	}
	for _, s := range []string{"", plain, "SHA1:" + plain, "SHA256:" + plain[:62], "SHA256:" + plain + "00", "SHA256:" + plain[:63] + "g"} {
		if _, err := ParseCAFingerprint(s); err == nil {
			t.Errorf("ParseCAFingerprint(%q) accepted a malformed fingerprint", s)
		}
	}
	if got := FormatCAFingerprint(p.Root.Raw); got != banner {
		t.Errorf("FormatCAFingerprint = %q, want the banner form %q", got, banner)
	}
}

func TestFetchCAByFingerprint_MatchPinsTheRoot(t *testing.T) {
	p := testpki.New(t, "a", "127.0.0.1")
	srv := testpki.NewServer(t, p, okHandler())

	ca, err := FetchCAByFingerprint(context.Background(), srv.URL, mustParseFP(t, testpki.Fingerprint(p.Root.Raw)))
	if err != nil {
		t.Fatalf("FetchCAByFingerprint with the right root fingerprint: %v", err)
	}
	if !ca.Cert.Equal(p.Root) {
		t.Fatalf("pinned %q, want the root", ca.Cert.Subject)
	}
	if ca.Fingerprint != testpki.Fingerprint(p.Root.Raw) {
		t.Fatalf("Fingerprint = %q", ca.Fingerprint)
	}
	if !strings.Contains(string(ca.PEM), "BEGIN CERTIFICATE") || strings.Contains(string(ca.PEM), "PRIVATE") {
		t.Fatalf("PEM is not one certificate: %q", ca.PEM)
	}
}

// Every refusal: a wrong fingerprint, a fingerprint of the leaf or of the issuer (the pin is
// the root, never the leaf), a chain that does not verify for the host even though the
// fingerprint matches, and a plain-http URL.
func TestFetchCAByFingerprint_Refusals(t *testing.T) {
	p := testpki.New(t, "a", "127.0.0.1")
	other := testpki.New(t, "b", "127.0.0.1")
	srv := testpki.NewServer(t, p, okHandler())
	wrongName := testpki.New(t, "c", "keyorix.lab.example")
	srvWrongName := testpki.NewServer(t, wrongName, okHandler())
	ctx := context.Background()

	cases := []struct {
		name, url, fp, want string
	}{
		{"wrong fingerprint", srv.URL, testpki.Fingerprint(other.Root.Raw), "does not match"},
		{"leaf fingerprint", srv.URL, testpki.Fingerprint(p.Leaf.Raw), "not a CA"},
		{"issuer fingerprint", srv.URL, testpki.Fingerprint(p.Issuer.Raw), "not the root"},
		{"name not covered", srvWrongName.URL, testpki.Fingerprint(wrongName.Root.Raw), "127.0.0.1"},
		{"plain http", strings.Replace(srv.URL, "https://", "http://", 1), testpki.Fingerprint(p.Root.Raw), "https"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ca, err := FetchCAByFingerprint(ctx, tc.url, mustParseFP(t, tc.fp))
			if err == nil {
				t.Fatalf("accepted (pinned %v)", ca.Cert.Subject)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not say %q", err, tc.want)
			}
		})
	}
}

// The pin is the root, never the server's own certificate, even when that certificate is a
// self-signed CA (httptest's shape, and some hand-made setups): renewing it would break the pin.
func TestFetchCAByFingerprint_RefusesServerCertThatIsACA(t *testing.T) {
	srv := newTLSServer(t) // httptest: one self-signed certificate with IsCA set
	if !srv.Certificate().IsCA {
		t.Fatal("premise: httptest's certificate is a CA")
	}
	_, err := FetchCAByFingerprint(context.Background(), srv.URL, mustParseFP(t, testpki.Fingerprint(srv.Certificate().Raw)))
	if err == nil || !strings.Contains(err.Error(), "server's own certificate") {
		t.Fatalf("pinned the server's own certificate: %v", err)
	}
}

// A wrong fingerprint names what the server presented (a diagnostic, to compare), and
// offers nothing to accept.
func TestFetchCAByFingerprint_MismatchShowsPresentedNeverAccept(t *testing.T) {
	p := testpki.New(t, "a", "127.0.0.1")
	other := testpki.New(t, "b", "127.0.0.1")
	srv := testpki.NewServer(t, p, okHandler())

	_, err := FetchCAByFingerprint(context.Background(), srv.URL, mustParseFP(t, testpki.Fingerprint(other.Root.Raw)))
	if _, ok := errors.AsType[*CAFingerprintMismatchError](err); !ok {
		t.Fatalf("want *CAFingerprintMismatchError, got %T %v", err, err)
	}
	msg := err.Error()
	if !strings.Contains(msg, testpki.Fingerprint(p.Root.Raw)) || !strings.Contains(msg, testpki.Fingerprint(other.Root.Raw)) {
		t.Fatalf("message should name both fingerprints: %s", msg)
	}
	assertNoAcceptOffer(t, msg)
}

func writePin(t *testing.T, pemBytes []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pinned-ca.pem")
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPinnedClient_TrustsPinnedRoot(t *testing.T) {
	p := testpki.New(t, "a", "127.0.0.1")
	srv := testpki.NewServer(t, p, okHandler())
	c, err := NewHardenedHTTPClientWithPinnedCA(writePin(t, p.RootPEM()), testpki.Fingerprint(p.Root.Raw))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Get(srv.URL) //nolint:noctx
	if err != nil {
		t.Fatalf("pinned client refused the pinned server: %v", err)
	}
	_ = resp.Body.Close()
}

// ADR-126 2.4: a pinned server whose chain no longer verifies is a hard error, SSH style,
// with no "accept anyway".
func TestPinnedClient_ChangedCAIsHardError(t *testing.T) {
	p := testpki.New(t, "a", "127.0.0.1")
	attacker := testpki.New(t, "evil", "127.0.0.1")
	srv := testpki.NewServer(t, p, okHandler())
	c, err := NewHardenedHTTPClientWithPinnedCA(writePin(t, p.RootPEM()), testpki.Fingerprint(p.Root.Raw))
	if err != nil {
		t.Fatal(err)
	}
	srv.Use(attacker)
	srv.CloseClientConnections()

	resp, err := c.Get(srv.URL) //nolint:noctx
	if resp != nil {
		_ = resp.Body.Close()
	}
	var changed *PinnedCAChangedError
	if !errors.As(err, &changed) {
		t.Fatalf("want *PinnedCAChangedError, got %T %v", err, err)
	}
	if changed.Pinned != testpki.Fingerprint(p.Root.Raw) || changed.Presented != testpki.Fingerprint(attacker.Root.Raw) {
		t.Fatalf("pinned=%s presented=%s", changed.Pinned, changed.Presented)
	}
	msg, ok := DescribeTransportError(err)
	if !ok {
		t.Fatalf("DescribeTransportError did not recognise %v", err)
	}
	for _, want := range []string{"CA changed", "rotation or an attack", changed.Pinned, changed.Presented, "keyorix login --ca-fingerprint <"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
	assertNoAcceptOffer(t, msg)
}

// The pinned file is checked against the fingerprint stored with it: a file changed on disk
// is refused, not trusted.
func TestPinnedClient_FileNoLongerHoldsThePin(t *testing.T) {
	p := testpki.New(t, "a", "127.0.0.1")
	other := testpki.New(t, "b", "127.0.0.1")
	path := writePin(t, other.RootPEM())
	if _, err := NewHardenedHTTPClientWithPinnedCA(path, testpki.Fingerprint(p.Root.Raw)); err == nil ||
		!strings.Contains(err.Error(), "no longer holds") {
		t.Fatalf("a pin file holding another CA was accepted: %v", err)
	}
	both := writePin(t, append(p.RootPEM(), other.RootPEM()...))
	if _, err := NewHardenedHTTPClientWithPinnedCA(both, testpki.Fingerprint(p.Root.Raw)); err == nil {
		t.Fatal("a pin file holding a second CA was accepted")
	}
	if _, err := NewHardenedHTTPClientWithPinnedCA(writePin(t, p.RootPEM()), "SHA256:00"); err == nil {
		t.Fatal("a malformed stored fingerprint was accepted")
	}
}

// With neither a fingerprint nor a CA file, an untrusted private CA is refused and the
// message says how to use either path; the fingerprint it saw is a diagnostic only.
func TestDescribeTransportError_UntrustedCA(t *testing.T) {
	p := testpki.New(t, "a", "127.0.0.1")
	srv := testpki.NewServer(t, p, okHandler())
	resp, err := NewHardenedHTTPClient().Get(srv.URL) //nolint:noctx
	if resp != nil {
		_ = resp.Body.Close()
	}
	msg, ok := DescribeTransportError(err)
	if !ok {
		t.Fatalf("not described: %v", err)
	}
	for _, want := range []string{testpki.Fingerprint(p.Root.Raw), "keyorix login --ca-fingerprint <", "--ca-file", "not trusted on this machine"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
	assertNoAcceptOffer(t, msg)
}

// The legacy self-signed leaf is not a CA: the message says to use its file, not a
// fingerprint (which would be refused).
func TestDescribeTransportError_SelfSignedLeaf(t *testing.T) {
	p := testpki.SelfSignedLeaf(t, "127.0.0.1")
	srv := testpki.NewServer(t, p, okHandler())
	resp, err := NewHardenedHTTPClient().Get(srv.URL) //nolint:noctx
	if resp != nil {
		_ = resp.Body.Close()
	}
	msg, _ := DescribeTransportError(err)
	if !strings.Contains(msg, "self-signed") || !strings.Contains(msg, "--ca-file") {
		t.Fatalf("self-signed leaf message:\n%s", msg)
	}
	assertNoAcceptOffer(t, msg)
}

// A certificate for other names says which names it is for.
func TestDescribeTransportError_WrongName(t *testing.T) {
	p := testpki.New(t, "a", "keyorix.lab.example")
	srv := testpki.NewServer(t, p, okHandler())
	c, err := NewHardenedHTTPClientWithPinnedCA(writePin(t, p.RootPEM()), testpki.Fingerprint(p.Root.Raw))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Get(srv.URL) //nolint:noctx
	if resp != nil {
		_ = resp.Body.Close()
	}
	if errors.As(err, new(*PinnedCAChangedError)) {
		t.Fatalf("a name mismatch under the pinned CA is not a CA change: %v", err)
	}
	msg, _ := DescribeTransportError(err)
	if !strings.Contains(msg, "keyorix.lab.example") || !strings.Contains(msg, "127.0.0.1") {
		t.Fatalf("wrong-name message should name the certificate's names and the address used:\n%s", msg)
	}
}

func TestInspectTLS_ReportsPresentedCA(t *testing.T) {
	p := testpki.New(t, "a", "127.0.0.1")
	srv := testpki.NewServer(t, p, okHandler())
	rep, err := InspectTLS(context.Background(), srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verified || !rep.UnknownAuthority {
		t.Fatalf("Verified=%v UnknownAuthority=%v, want an untrusted CA", rep.Verified, rep.UnknownAuthority)
	}
	if rep.PresentedCAFingerprint != testpki.Fingerprint(p.Root.Raw) || rep.PresentedCAKind != PresentedRootCA {
		t.Fatalf("presented CA = %s (%s)", rep.PresentedCAFingerprint, rep.PresentedCAKind)
	}
}

// assertNoAcceptOffer fails when a trust refusal offers to accept the certificate: there is
// no trust-on-first-use path (ADR-126 decision 3).
func assertNoAcceptOffer(t *testing.T, msg string) {
	t.Helper()
	low := strings.ToLower(msg)
	for _, bad := range []string{"[y/n]", "(yes/no)", "accept", "trust this ca?", "trust it anyway", "continue anyway"} {
		if strings.Contains(low, bad) {
			t.Errorf("message offers to accept the certificate (%q):\n%s", bad, msg)
		}
	}
}

// A certificate for another name that no trusted CA signed says nothing the CLI may repeat as
// advice: Go checks the name before it builds the chain, so a wrong-name error carries a leaf
// of any origin. With a pin, that case is a CA change, not a name problem.
func TestPinnedClient_ChangedCAWithWrongNameIsHardError(t *testing.T) {
	p := testpki.New(t, "a", "127.0.0.1")
	attacker := testpki.New(t, "evil", "evil.example")
	srv := testpki.NewServer(t, p, okHandler())
	c, err := NewHardenedHTTPClientWithPinnedCA(writePin(t, p.RootPEM()), testpki.Fingerprint(p.Root.Raw))
	if err != nil {
		t.Fatal(err)
	}
	srv.Use(attacker)
	srv.CloseClientConnections()

	resp, err := c.Get(srv.URL) //nolint:noctx
	if resp != nil {
		_ = resp.Body.Close()
	}
	if _, changed := errors.AsType[*PinnedCAChangedError](err); !changed {
		t.Fatalf("want *PinnedCAChangedError, got %T %v", err, err)
	}
	msg, ok := DescribeTransportError(err)
	if !ok {
		t.Fatalf("DescribeTransportError did not recognise %v", err)
	}
	if !strings.Contains(msg, "CA changed") {
		t.Errorf("message lacks \"CA changed\":\n%s", msg)
	}
	if strings.Contains(msg, "evil.example") {
		t.Errorf("message repeats a name from an untrusted certificate:\n%s", msg)
	}
}

// Same trust, wrong name: the URL suggestion is right. A wrong name under a CA this machine
// does not trust must not suggest a URL (the default client has the system roots).
func TestDescribeTransportError_WrongNameUntrustedCASuggestsNoURL(t *testing.T) {
	attacker := testpki.New(t, "evil", "evil.example")
	srv := testpki.NewServer(t, attacker, okHandler())
	resp, err := NewHardenedHTTPClient().Get(srv.URL) //nolint:noctx
	if resp != nil {
		_ = resp.Body.Close()
	}
	msg, ok := DescribeTransportError(err)
	if !ok {
		t.Fatalf("not described: %v", err)
	}
	if strings.Contains(msg, "use https://evil.example") || strings.Contains(msg, "evil.example") {
		t.Errorf("advice built from an untrusted certificate:\n%s", msg)
	}
	if !strings.Contains(msg, "not trusted on this machine") {
		t.Errorf("message lacks \"not trusted on this machine\":\n%s", msg)
	}
	assertNoAcceptOffer(t, msg)
}

// The CA-file client is covered too: a wrong-name leaf from another CA is "not trusted", not
// a name hint.
func TestDescribeTransportError_WrongNameOtherCAWithCAFile(t *testing.T) {
	p := testpki.New(t, "a", "127.0.0.1")
	attacker := testpki.New(t, "evil", "evil.example")
	srv := testpki.NewServer(t, attacker, okHandler())
	c, err := NewHardenedHTTPClientWithCAFile(writePin(t, p.RootPEM()))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Get(srv.URL) //nolint:noctx
	if resp != nil {
		_ = resp.Body.Close()
	}
	msg, _ := DescribeTransportError(err)
	if strings.Contains(msg, "evil.example") || !strings.Contains(msg, "not trusted on this machine") {
		t.Fatalf("message:\n%s", msg)
	}
}

func TestInspectTLS_WrongNameUntrustedCAIsUnknownAuthority(t *testing.T) {
	// A CA file (a pool) rather than the system roots: the macOS system verifier reports an
	// unknown authority before it looks at names, so only a pool exercises Go's own order.
	p := testpki.New(t, "a", "127.0.0.1")
	attacker := testpki.New(t, "evil", "evil.example")
	srv := testpki.NewServer(t, attacker, okHandler())
	rep, err := InspectTLS(context.Background(), srv.URL, writePin(t, p.RootPEM()))
	if err != nil {
		t.Fatal(err)
	}
	if !rep.UnknownAuthority || rep.NameMismatch != "" {
		t.Fatalf("UnknownAuthority=%v NameMismatch=%q, want an untrusted CA and no name hint", rep.UnknownAuthority, rep.NameMismatch)
	}
}
