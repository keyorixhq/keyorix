package localca

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"testing"
	"time"
)

// gcmSealer stands in for the server's DEK-backed encryption service.
type gcmSealer struct{ aead cipher.AEAD }

func newGCMSealer(t *testing.T) *gcmSealer {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	b, _ := aes.NewCipher(k)
	g, _ := cipher.NewGCM(b)
	return &gcmSealer{aead: g}
}

func (s *gcmSealer) Seal(pt, aad []byte) ([]byte, error) {
	n := make([]byte, s.aead.NonceSize())
	_, _ = rand.Read(n)
	return s.aead.Seal(n, n, pt, aad), nil
}

func (s *gcmSealer) Open(ct, aad []byte) ([]byte, error) {
	if len(ct) < s.aead.NonceSize() {
		return nil, errors.New("short")
	}
	return s.aead.Open(nil, ct[:s.aead.NonceSize()], ct[s.aead.NonceSize():], aad)
}

type failSealer struct{}

func (failSealer) Seal(_, _ []byte) ([]byte, error) { return nil, errors.New("kms down") }
func (failSealer) Open(_, _ []byte) ([]byte, error) { return nil, errors.New("kms down") }

func caParams(mode RootKeyMode, pass string) CAParams {
	return CAParams{Names: labNames, Mode: mode, Passphrase: []byte(pass), Clock: fixedClock(testNow)}
}

func TestCreateCA_ExportMode(t *testing.T) {
	ca, err := CreateCA(caParams(RootKeyExport, testPass))
	if err != nil {
		t.Fatal(err)
	}
	if len(ca.RootKeyExport) == 0 {
		t.Fatal("export mode must return the encrypted root key")
	}
	if err := VerifyRootKeyExport(ca.RootKeyExport, []byte(testPass), ca.RootCertDER); err != nil {
		t.Fatalf("the returned export must decrypt with the passphrase: %v", err)
	}
	if err := VerifyRootKeyExport(ca.RootKeyExport, []byte("a different passphrase"), ca.RootCertDER); err == nil {
		t.Fatal("the export must not decrypt with another passphrase")
	}
	if err := VerifyIssuer(ca.IssuerCertDER, ca.RootCertDER, testOpts(labNames)); err != nil {
		t.Fatal(err)
	}
	if ca.Issuer == nil || !bytes.Equal(ca.Issuer.CertDER(), ca.IssuerCertDER) {
		t.Fatal("issuer missing or inconsistent")
	}
}

func TestCreateCA_DiscardMode(t *testing.T) {
	ca, err := CreateCA(caParams(RootKeyDiscard, ""))
	if err != nil {
		t.Fatal(err)
	}
	if ca.RootKeyExport != nil {
		t.Fatal("discard mode must return no root key blob")
	}
	if err := VerifyIssuer(ca.IssuerCertDER, ca.RootCertDER, testOpts(labNames)); err != nil {
		t.Fatal(err)
	}
	// A passphrase given in discard mode is ignored, not used to export.
	ca, err = CreateCA(caParams(RootKeyDiscard, testPass))
	if err != nil || ca.RootKeyExport != nil {
		t.Fatalf("discard with a passphrase must still discard: %v %v", err, ca)
	}
}

func TestCreateCA_DefaultModeIsExportAndNeedsAPassphrase(t *testing.T) {
	p := CAParams{Names: labNames, Clock: fixedClock(testNow)} // Mode left at its zero value
	if _, err := CreateCA(p); !IsProblem(err, ProblemPassphraseTooShort) {
		t.Fatalf("an unset mode with no passphrase must refuse (it is export, never discard): %v", err)
	}
	p.Passphrase = []byte("too short")
	if _, err := CreateCA(p); !IsProblem(err, ProblemPassphraseTooShort) {
		t.Fatalf("a short passphrase must refuse: %v", err)
	}
}

func TestCreateCA_Refusals(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*CAParams)
		want   Problem
	}{
		{"no names", func(p *CAParams) { p.Names = nil }, ProblemNamesEmpty},
		{"wildcard", func(p *CAParams) { p.Names = []string{"*.example.com"} }, ProblemNameWildcard},
		{"loopback mixed", func(p *CAParams) { p.Names = []string{"localhost", "keyorix.lab.example"} }, ProblemNameLoopbackMixed},
		{"implausible clock", func(p *CAParams) { p.Clock = fixedClock(time.Unix(86400, 0)) }, ProblemClockImplausible},
		{"clock before the build date", func(p *CAParams) { p.BuildDate = "2031-01-01T00:00:00Z" }, ProblemClockImplausible},
		{"negative lifetime", func(p *CAParams) { p.Lifetime = -1 }, ProblemLifetimeInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := caParams(RootKeyDiscard, "")
			tc.mutate(&p)
			if _, err := CreateCA(p); !IsProblem(err, tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

func discardCA(t *testing.T) *NewCA {
	t.Helper()
	ca, err := CreateCA(caParams(RootKeyDiscard, ""))
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func (ca *NewCA) pools(t *testing.T) (*x509.CertPool, *x509.CertPool) {
	t.Helper()
	root, err := x509.ParseCertificate(ca.RootCertDER)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := x509.ParseCertificate(ca.IssuerCertDER)
	if err != nil {
		t.Fatal(err)
	}
	r, i := x509.NewCertPool(), x509.NewCertPool()
	r.AddCert(root)
	i.AddCert(iss)
	return r, i
}

func TestIssueLeaf_VerifiesForEveryNameThroughX509(t *testing.T) {
	ca := discardCA(t)
	leaf, err := ca.Issuer.IssueLeaf(LeafParams{Clock: fixedClock(testNow)})
	if err != nil {
		t.Fatal(err)
	}
	roots, inter := ca.pools(t)
	parsed, _ := x509.ParseCertificate(leaf.ChainDER()[0])
	for _, name := range []string{"keyorix.lab.example", "10.20.0.5", "localhost", "127.0.0.1", "::1"} {
		if _, err := parsed.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: name, CurrentTime: testNow.Add(time.Minute)}); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
	if _, err := parsed.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: "evil.example", CurrentTime: testNow.Add(time.Minute)}); err == nil {
		t.Error("another name must not verify")
	}
	if got := leaf.NotAfter.Sub(testNow); got != DefaultLeafLifetime {
		t.Errorf("leaf lifetime = %s, want 90 days", got)
	}
	if len(leaf.ChainDER()) != 3 || !bytes.Equal(leaf.ChainDER()[1], ca.IssuerCertDER) || !bytes.Equal(leaf.ChainDER()[2], ca.RootCertDER) {
		t.Error("presented chain must be leaf, issuer, root")
	}
	if leaf.Serial == "" || leaf.Fingerprint != Fingerprint(leaf.ChainDER()[0]) || len(leaf.SANs) != 5 {
		t.Errorf("leaf metadata incomplete: %+v", leaf)
	}
}

func TestIssueLeaf_FreshKeyAndSerialEachTime(t *testing.T) {
	ca := discardCA(t)
	a, err := ca.Issuer.IssueLeaf(LeafParams{Clock: fixedClock(testNow)})
	if err != nil {
		t.Fatal(err)
	}
	b, err := ca.Issuer.IssueLeaf(LeafParams{Clock: fixedClock(testNow)})
	if err != nil {
		t.Fatal(err)
	}
	if a.Serial == b.Serial || a.key.Equal(b.key) {
		t.Fatal("each renewal needs a new serial and a new key")
	}
}

func TestIssueLeaf_ShortLifetimeAndClamping(t *testing.T) {
	ca := discardCA(t)
	short, err := ca.Issuer.IssueLeaf(LeafParams{Lifetime: 2 * time.Minute, Clock: fixedClock(testNow)})
	if err != nil {
		t.Fatal(err)
	}
	if got := short.NotAfter.Sub(testNow); got != 2*time.Minute {
		t.Fatalf("lifetime = %s, want 2m", got)
	}
	// 10 days before the issuer expires, a 90-day leaf is cut to the issuer's end.
	late := ca.Issuer.cert.NotAfter.Add(-10 * 24 * time.Hour)
	cut, err := ca.Issuer.IssueLeaf(LeafParams{Clock: fixedClock(late)})
	if err != nil {
		t.Fatal(err)
	}
	if !cut.NotAfter.Equal(ca.Issuer.cert.NotAfter) {
		t.Fatalf("leaf NotAfter = %s, want the issuer's %s", cut.NotAfter, ca.Issuer.cert.NotAfter)
	}
}

func TestIssueLeaf_Refusals(t *testing.T) {
	ca := discardCA(t)
	if _, err := ca.Issuer.IssueLeaf(LeafParams{Clock: fixedClock(time.Unix(5, 0))}); !IsProblem(err, ProblemClockImplausible) {
		t.Errorf("implausible clock: %v", err)
	}
	if _, err := ca.Issuer.IssueLeaf(LeafParams{Clock: fixedClock(ca.Issuer.cert.NotAfter.Add(time.Hour))}); !IsProblem(err, ProblemExpired) {
		t.Errorf("expired issuer: %v", err)
	}
	if _, err := ca.Issuer.IssueLeaf(LeafParams{Lifetime: -1, Clock: fixedClock(testNow)}); !IsProblem(err, ProblemLifetimeInvalid) {
		t.Errorf("negative lifetime: %v", err)
	}
}

func TestLeaf_ServesARealTLSHandshake(t *testing.T) {
	ca := discardCA(t)
	leaf, err := ca.Issuer.IssueLeaf(LeafParams{Clock: fixedClock(testNow)})
	if err != nil {
		t.Fatal(err)
	}
	cert := leaf.TLSCertificate()
	if cert.PrivateKey == nil || len(cert.Certificate) != 3 {
		t.Fatal("the TLS certificate must carry the key and the 3-certificate chain")
	}
	roots, _ := ca.pools(t)
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close() }()
	defer func() { _ = c2.Close() }()
	errc := make(chan error, 1)
	go func() {
		s := tls.Server(c1, &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }})
		errc <- s.Handshake()
	}()
	cl := tls.Client(c2, &tls.Config{RootCAs: roots, ServerName: "10.20.0.5", Time: func() time.Time { return testNow.Add(time.Minute) }})
	if err := cl.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-errc; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
}

func TestIssuerSealAndOpen(t *testing.T) {
	ca := discardCA(t)
	s := newGCMSealer(t)
	aad := []byte("tls_ca/row-1")
	sealed, err := ca.Issuer.Seal(s, aad)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(ca.Issuer.key)
	scalar, _ := ca.Issuer.key.Bytes()
	if bytes.Contains(sealed, der) || bytes.Contains(sealed, scalar) {
		t.Fatal("the sealed issuer key holds the plaintext key")
	}
	o := testOpts(labNames)
	opened, err := OpenIssuer(s, sealed, aad, ca.IssuerCertDER, ca.RootCertDER, o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := opened.IssueLeaf(LeafParams{Clock: fixedClock(testNow)}); err != nil {
		t.Fatalf("the reopened issuer must issue: %v", err)
	}

	other := discardCA(t)
	otherSealed, _ := other.Issuer.Seal(s, aad)
	cases := []struct {
		name   string
		sealer Sealer
		sealed []byte
		aad    []byte
		issuer []byte
		root   []byte
		opts   VerifyOptions
		want   Problem
	}{
		{"wrong AAD (a row swapped)", s, sealed, []byte("tls_ca/row-2"), ca.IssuerCertDER, ca.RootCertDER, o, ProblemOpenFailed},
		{"garbage ciphertext", s, []byte("nope"), aad, ca.IssuerCertDER, ca.RootCertDER, o, ProblemOpenFailed},
		{"sealer failing", failSealer{}, sealed, aad, ca.IssuerCertDER, ca.RootCertDER, o, ProblemOpenFailed},
		{"key of another CA", s, otherSealed, aad, ca.IssuerCertDER, ca.RootCertDER, o, ProblemIssuerInvalid},
		{"issuer from another root", s, sealed, aad, ca.IssuerCertDER, other.RootCertDER, o, ProblemNotChained},
		{"names changed after creation", s, sealed, aad, ca.IssuerCertDER, ca.RootCertDER, testOpts([]string{"keyorix.lab.example", "10.20.0.5", "new.lab.example"}), ProblemNameOutsideCA},
		{"implausible clock", s, sealed, aad, ca.IssuerCertDER, ca.RootCertDER, VerifyOptions{Names: labNames, Now: fixedClock(time.Unix(9, 0))}, ProblemClockImplausible},
		{"garbage issuer certificate", s, sealed, aad, []byte("x"), ca.RootCertDER, o, ProblemMalformedCert},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := OpenIssuer(tc.sealer, tc.sealed, tc.aad, tc.issuer, tc.root, tc.opts); !IsProblem(err, tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
	if _, err := ca.Issuer.Seal(failSealer{}, aad); !IsProblem(err, ProblemSealFailed) {
		t.Errorf("a failing sealer must surface as seal-failed: %v", err)
	}
}
