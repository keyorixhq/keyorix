package localca

import (
	"crypto/ecdsa"
	"crypto/x509"
	"net"
	"testing"
	"time"
)

var labNames = []string{"keyorix.lab.example", "10.20.0.5"}

func TestTemplates_RootShape(t *testing.T) {
	c := buildChain(t, labNames, testNow)
	r := c.root
	if !r.IsCA || !r.BasicConstraintsValid {
		t.Fatal("root must be a CA with valid basic constraints")
	}
	if r.MaxPathLen != 1 || r.MaxPathLenZero {
		t.Fatalf("root MaxPathLen = %d (zero=%v), want 1", r.MaxPathLen, r.MaxPathLenZero)
	}
	if r.KeyUsage != x509.KeyUsageCertSign {
		t.Fatalf("root KeyUsage = %v, want CertSign only", r.KeyUsage)
	}
	if _, ok := r.PublicKey.(*ecdsa.PublicKey); !ok || r.SignatureAlgorithm != x509.ECDSAWithSHA256 {
		t.Fatalf("root must be ECDSA P-256 / SHA-256, got %T %v", r.PublicKey, r.SignatureAlgorithm)
	}
	if got := r.NotAfter.Sub(testNow); got != DefaultCALifetime {
		t.Fatalf("root lifetime from now = %s, want %s (5 years)", got, DefaultCALifetime)
	}
	if got := testNow.Sub(r.NotBefore); got != time.Hour {
		t.Fatalf("root NotBefore backdate = %s, want 1h", got)
	}
}

func TestTemplates_IssuerShape(t *testing.T) {
	c := buildChain(t, labNames, testNow)
	i := c.issuer
	if !i.IsCA || i.MaxPathLen != 0 || !i.MaxPathLenZero {
		t.Fatalf("issuer must be a CA with MaxPathLen 0 and MaxPathLenZero, got IsCA=%v len=%d zero=%v", i.IsCA, i.MaxPathLen, i.MaxPathLenZero)
	}
	if i.KeyUsage != x509.KeyUsageCertSign {
		t.Fatalf("issuer KeyUsage = %v, want CertSign only", i.KeyUsage)
	}
	if len(i.ExtKeyUsage) != 1 || i.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatalf("issuer EKU = %v, want [serverAuth]", i.ExtKeyUsage)
	}
	if got := i.NotAfter.Sub(testNow); got != DefaultCALifetime {
		t.Fatalf("issuer lifetime = %s, want the root's %s", got, DefaultCALifetime)
	}
}

func TestTemplates_LeafShape(t *testing.T) {
	c := buildChain(t, labNames, testNow)
	l := c.leaf
	if l.IsCA {
		t.Fatal("leaf must not be a CA")
	}
	if l.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Fatalf("leaf KeyUsage = %v, want DigitalSignature", l.KeyUsage)
	}
	if len(l.ExtKeyUsage) != 1 || l.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatalf("leaf EKU = %v, want [serverAuth]", l.ExtKeyUsage)
	}
	if got := l.NotAfter.Sub(testNow); got != DefaultLeafLifetime {
		t.Fatalf("leaf lifetime = %s, want %s (90 days)", got, DefaultLeafLifetime)
	}
	if got := testNow.Sub(l.NotBefore); got != time.Hour {
		t.Fatalf("leaf NotBefore backdate = %s, want 1h", got)
	}
	if len(l.CRLDistributionPoints) != 0 || len(l.OCSPServer) != 0 || len(l.IssuingCertificateURL) != 0 {
		t.Fatalf("leaf must carry no CRL DP, OCSP or AIA URL: %v %v %v", l.CRLDistributionPoints, l.OCSPServer, l.IssuingCertificateURL)
	}
	for _, ca := range []*x509.Certificate{c.root, c.issuer} {
		if len(ca.CRLDistributionPoints) != 0 || len(ca.OCSPServer) != 0 || len(ca.IssuingCertificateURL) != 0 {
			t.Fatalf("%s must carry no revocation URL", ca.Subject.CommonName)
		}
	}
	wantDNS := []string{"keyorix.lab.example", "localhost"}
	if len(l.DNSNames) != len(wantDNS) || l.DNSNames[0] != wantDNS[0] || l.DNSNames[1] != wantDNS[1] {
		t.Fatalf("leaf DNS SANs = %v, want %v", l.DNSNames, wantDNS)
	}
	wantIPs := []net.IP{net.ParseIP("10.20.0.5"), net.ParseIP("127.0.0.1"), net.IPv6loopback}
	if len(l.IPAddresses) != len(wantIPs) {
		t.Fatalf("leaf IP SANs = %v, want %v", l.IPAddresses, wantIPs)
	}
	for i := range wantIPs {
		if !l.IPAddresses[i].Equal(wantIPs[i]) {
			t.Fatalf("leaf IP SAN %d = %v, want %v", i, l.IPAddresses[i], wantIPs[i])
		}
	}
}

func TestTemplates_ChainVerifiesThroughX509(t *testing.T) {
	c := buildChain(t, labNames, testNow)
	for _, name := range []string{"keyorix.lab.example", "10.20.0.5", "localhost", "127.0.0.1", "::1"} {
		if err := c.verifyX509(c.leaf, name, testNow); err != nil {
			t.Errorf("leaf should verify for %q: %v", name, err)
		}
	}
}

func TestTemplates_SerialsAreRandomAndPositive(t *testing.T) {
	a, err := LeafTemplate(labNames, testNow, 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LeafTemplate(labNames, testNow, 0)
	if err != nil {
		t.Fatal(err)
	}
	if a.SerialNumber.Sign() <= 0 || b.SerialNumber.Sign() <= 0 {
		t.Fatal("serials must be positive")
	}
	if a.SerialNumber.Cmp(b.SerialNumber) == 0 {
		t.Fatal("two templates got the same serial")
	}
	if a.SerialNumber.BitLen() < 64 {
		t.Fatalf("serial has only %d bits", a.SerialNumber.BitLen())
	}
}

func TestTemplates_Lifetimes(t *testing.T) {
	cases := []struct {
		name     string
		lifetime time.Duration
		want     time.Duration
		bad      bool
	}{
		{"zero means default", 0, 0, false},
		{"explicit two minutes", 2 * time.Minute, 2 * time.Minute, false},
		{"negative is refused", -time.Hour, 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, mk := range []struct {
				name string
				fn   func([]string, time.Time, time.Duration) (*x509.Certificate, error)
				def  time.Duration
			}{
				{"root", RootTemplate, DefaultCALifetime},
				{"issuer", IssuerTemplate, DefaultCALifetime},
				{"leaf", LeafTemplate, DefaultLeafLifetime},
			} {
				c, err := mk.fn(labNames, testNow, tc.lifetime)
				if tc.bad {
					if !IsProblem(err, ProblemLifetimeInvalid) {
						t.Fatalf("%s: want lifetime-invalid, got %v", mk.name, err)
					}
					continue
				}
				if err != nil {
					t.Fatalf("%s: %v", mk.name, err)
				}
				want := tc.want
				if want == 0 {
					want = mk.def
				}
				if got := c.NotAfter.Sub(testNow); got != want {
					t.Fatalf("%s: lifetime %s, want %s", mk.name, got, want)
				}
			}
		})
	}
}
