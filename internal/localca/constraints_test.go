package localca

import (
	"crypto/x509"
	"errors"
	"net"
	"reflect"
	"testing"
)

// These tests assert through crypto/x509 itself, not through this package's own
// verify helpers: the name constraints are only worth anything if an unmodified
// RFC 5280 path validator enforces them.

func TestConstraints_ExactPermittedSubtreesOnRootAndIssuer(t *testing.T) {
	c := buildChain(t, labNames, testNow)
	wantDNS := []string{"keyorix.lab.example", "localhost"}
	wantIPs := []string{"10.20.0.5/32", "127.0.0.1/32", "::1/128"}
	for _, ca := range []*x509.Certificate{c.root, c.issuer} {
		if !ca.PermittedDNSDomainsCritical {
			t.Errorf("%s: name constraints must be critical", ca.Subject.CommonName)
		}
		if !reflect.DeepEqual(ca.PermittedDNSDomains, wantDNS) {
			t.Errorf("%s: permitted DNS = %v, want %v", ca.Subject.CommonName, ca.PermittedDNSDomains, wantDNS)
		}
		var got []string
		for _, r := range ca.PermittedIPRanges {
			got = append(got, r.String())
		}
		if !reflect.DeepEqual(got, wantIPs) {
			t.Errorf("%s: permitted IP ranges = %v, want %v", ca.Subject.CommonName, got, wantIPs)
		}
		if len(ca.ExcludedDNSDomains)+len(ca.ExcludedIPRanges) != 0 {
			t.Errorf("%s: no excluded subtrees expected", ca.Subject.CommonName)
		}
	}
	if c.leaf.PermittedDNSDomains != nil || c.leaf.PermittedIPRanges != nil {
		t.Error("a leaf carries no name constraints")
	}
}

func TestConstraints_LoopbackOnlyListStillConstrainsBothTypes(t *testing.T) {
	// Go applies a constraint type only when the CA lists a subtree of that
	// type; a loopback-only list must still leave DNS and IP both constrained.
	c := buildChain(t, []string{"localhost"}, testNow)
	if len(c.issuer.PermittedDNSDomains) != 1 || c.issuer.PermittedDNSDomains[0] != "localhost" {
		t.Fatalf("permitted DNS = %v", c.issuer.PermittedDNSDomains)
	}
	if len(c.issuer.PermittedIPRanges) != 2 {
		t.Fatalf("permitted IP ranges = %v, want 127.0.0.1/32 and ::1/128", c.issuer.PermittedIPRanges)
	}
}

// misissued signs a leaf for names with the issuer key, as a thief of the
// issuer key (or a bug) would, then runs crypto/x509 over it.
func misissued(t *testing.T, c *testChain, names []string) (*x509.Certificate, error) {
	t.Helper()
	lt, err := LeafTemplate(names, testNow, 0)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := sign(t, lt, c.issuer, &genKey(t).PublicKey, c.issuerKey)
	return leaf, c.verifyX509(leaf, names[0], testNow)
}

func TestConstraints_ViolationsFailX509Verification(t *testing.T) {
	c := buildChain(t, labNames, testNow)
	cases := []struct {
		name  string
		names []string
	}{
		{"other DNS name", []string{"evil.example"}},
		{"sibling of the configured name", []string{"other.lab.example"}},
		{"parent of the configured name", []string{"lab.example"}},
		{"suffix lookalike", []string{"notkeyorix.lab.example"}},
		{"other IPv4 address", []string{"10.20.0.6"}},
		{"public IPv4 address", []string{"8.8.8.8"}},
		{"other loopback address", []string{"127.0.0.2"}},
		{"IPv6 address", []string{"2001:db8::1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := misissued(t, c, tc.names)
			var inv x509.CertificateInvalidError
			if !errors.As(err, &inv) || inv.Reason != x509.CANotAuthorizedForThisName {
				t.Fatalf("crypto/x509 must refuse %v with CANotAuthorizedForThisName, got %v", tc.names, err)
			}
		})
	}
}

func TestConstraints_OneBadSANAmongGoodOnesFails(t *testing.T) {
	c := buildChain(t, labNames, testNow)
	_, err := misissued(t, c, []string{"keyorix.lab.example", "evil.example"})
	if err == nil {
		t.Fatal("a leaf with one SAN outside the constraints must not verify")
	}
}

func TestConstraints_InsideNamesStillVerify(t *testing.T) {
	c := buildChain(t, labNames, testNow)
	for _, name := range []string{"keyorix.lab.example", "10.20.0.5", "localhost", "127.0.0.1", "::1"} {
		if err := c.verifyX509(c.leaf, name, testNow); err != nil {
			t.Errorf("%q must verify: %v", name, err)
		}
	}
}

// A dNSName constraint also matches subdomains. The ADR says so; this pins it so
// nobody believes the constraint is narrower than it is.
func TestConstraints_SubdomainIsInsideADNSConstraint(t *testing.T) {
	c := buildChain(t, labNames, testNow)
	leaf, err := misissued(t, c, []string{"sub.keyorix.lab.example"})
	if err != nil {
		t.Fatalf("X.509 DNS constraints cover subdomains; verification failed: %v", err)
	}
	_ = leaf
}

func TestConstraints_RootAloneBlocksARogueLeafToo(t *testing.T) {
	c := buildChain(t, labNames, testNow)
	lt, err := LeafTemplate([]string{"evil.example"}, testNow, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Signed straight by the root key (a thief who had the root).
	leaf, _ := sign(t, lt, c.root, &genKey(t).PublicKey, c.rootKey)
	if err := c.verifyX509(leaf, "evil.example", testNow); err == nil {
		t.Fatal("a rogue leaf signed by the root must fail the root's own constraints")
	}
}

// The issuer is MaxPathLen 0: a second CA signed by it, and a leaf under that
// CA, must not build a valid path even for an in-constraint name.
func TestConstraints_IssuerCannotMintAnotherCA(t *testing.T) {
	c := buildChain(t, labNames, testNow)
	subKey := genKey(t)
	st, err := IssuerTemplate(labNames, testNow, 0)
	if err != nil {
		t.Fatal(err)
	}
	sub, _ := sign(t, st, c.issuer, &subKey.PublicKey, c.issuerKey)
	lt, err := LeafTemplate(labNames, testNow, 0)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := sign(t, lt, sub, &genKey(t).PublicKey, subKey)

	roots := x509.NewCertPool()
	roots.AddCert(c.root)
	inter := x509.NewCertPool()
	inter.AddCert(c.issuer)
	inter.AddCert(sub)
	_, err = leaf.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: inter, DNSName: "keyorix.lab.example", CurrentTime: testNow,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err == nil {
		t.Fatal("an intermediate minted by the MaxPathLen-0 issuer must be refused")
	}

	// An unconstrained CA signed by the issuer is refused as well.
	free := *st
	free.PermittedDNSDomains, free.PermittedIPRanges, free.PermittedDNSDomainsCritical = nil, nil, false
	freeKey := genKey(t)
	freeCA, _ := sign(t, &free, c.issuer, &freeKey.PublicKey, c.issuerKey)
	leaf2, _ := sign(t, lt, freeCA, &genKey(t).PublicKey, freeKey)
	inter.AddCert(freeCA)
	if _, err := leaf2.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: inter, DNSName: "keyorix.lab.example", CurrentTime: testNow,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err == nil {
		t.Fatal("an unconstrained intermediate signed by the issuer must be refused")
	}
}

func TestConstraints_IPv4IsConstrainedAs4Bytes(t *testing.T) {
	n, err := ParseNames([]string{"10.20.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	_, ranges := n.constraintSets()
	if len(ranges[0].IP) != net.IPv4len || len(ranges[0].Mask) != net.IPv4len {
		t.Fatalf("IPv4 constraint must be a 4-byte /32, got %v", ranges[0])
	}
}
