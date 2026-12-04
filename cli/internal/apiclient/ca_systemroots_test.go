package apiclient

import (
	"crypto/tls"
	"crypto/x509"
	"net/url"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/cli/internal/apiclient/testpki"
)

// With the system roots as trust, a chain that verifies only proves that some public CA
// certified the names (anyone can get such a certificate for their own domain), so a wrong-name
// error must never turn a certificate name into "use https://<name>". The system pool cannot
// be given a test CA on every platform (Go's darwin verifier ignores SSL_CERT_FILE), so these
// tests make chainTrustedFunc say "trusted" and feed a wrong-name verification error in.

func trustEveryChain(t *testing.T) {
	t.Helper()
	old := chainTrustedFunc
	chainTrustedFunc = func([]*x509.Certificate, *x509.CertPool) bool { return true }
	t.Cleanup(func() { chainTrustedFunc = old })
}

func wrongNameVerifyError(p *testpki.PKI, host string) *tls.CertificateVerificationError {
	return &tls.CertificateVerificationError{
		UnverifiedCertificates: []*x509.Certificate{p.Leaf, p.Issuer, p.Root},
		Err:                    x509.HostnameError{Certificate: p.Leaf, Host: host},
	}
}

func TestDescribeTransportError_WrongNameSystemRootsSuggestsNoURL(t *testing.T) {
	trustEveryChain(t)
	pubCert := testpki.New(t, "public", "kx-login.example")
	raw := "https://kx.corp:8443/api/v1/version"
	err := &url.Error{Op: "Get", URL: raw, Err: wrapUntrustedName(nil)(wrongNameVerifyError(pubCert, "kx.corp"))}

	msg, ok := DescribeTransportError(err)
	if !ok {
		t.Fatalf("not described: %v", err)
	}
	for _, bad := range []string{"use https://", "kx-login.example"} {
		if strings.Contains(msg, bad) {
			t.Errorf("message turns a system-roots certificate name into advice (%q):\n%s", bad, msg)
		}
	}
	for _, want := range []string{"kx.corp", "server.certificates.names"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
	assertNoAcceptOffer(t, msg)
}

// Under an explicit CA (pin or CA file) the same trusted wrong-name keeps its URL hint
// (ADR-126 2.11), so the fix does not reach the private-CA case.
func TestDescribeTransportError_WrongNameExplicitCAKeepsURLHint(t *testing.T) {
	trustEveryChain(t)
	p := testpki.New(t, "a", "keyorix.lab.example")
	pool := x509.NewCertPool()
	pool.AddCert(p.Root)
	err := &url.Error{Op: "Get", URL: "https://kx.corp:8443/x", Err: wrapUntrustedName(pool)(wrongNameVerifyError(p, "kx.corp"))}

	msg, ok := DescribeTransportError(err)
	if !ok || !strings.Contains(msg, "use https://keyorix.lab.example:8443") {
		t.Fatalf("explicit-CA wrong-name message should suggest the certificate's name:\n%s", msg)
	}
}

func TestInspectTLS_WrongNameSystemRootsHasNoNameAdvice(t *testing.T) {
	trustEveryChain(t)
	pubCert := testpki.New(t, "public", "kx-login.example")
	var rep TLSReport
	if err := rep.applyVerifyError(wrongNameVerifyError(pubCert, "kx.corp"), nil); err != nil {
		t.Fatal(err)
	}
	if rep.UnknownAuthority || !rep.NameFromSystemRoots || rep.NameMismatch == "" {
		t.Fatalf("UnknownAuthority=%v NameFromSystemRoots=%v NameMismatch=%q", rep.UnknownAuthority, rep.NameFromSystemRoots, rep.NameMismatch)
	}
	if strings.Contains(rep.NameMismatch, "kx-login.example") {
		t.Errorf("NameMismatch repeats a system-roots certificate name: %q", rep.NameMismatch)
	}

	// With explicit roots the names stay (the private-CA case of ADR-126 2.11).
	var withCA TLSReport
	pool := x509.NewCertPool()
	pool.AddCert(pubCert.Root)
	if err := withCA.applyVerifyError(wrongNameVerifyError(pubCert, "kx.corp"), pool); err != nil {
		t.Fatal(err)
	}
	if withCA.NameFromSystemRoots || !strings.Contains(withCA.NameMismatch, "kx-login.example") {
		t.Fatalf("explicit CA: NameFromSystemRoots=%v NameMismatch=%q", withCA.NameFromSystemRoots, withCA.NameMismatch)
	}
}
