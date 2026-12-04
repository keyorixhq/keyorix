package localca

import (
	"crypto/x509"
	"net"
	"strings"
	"testing"
)

// FuzzVerifyParsing feeds arbitrary bytes to everything the verify helpers
// parse: three DER blobs (leaf, issuer, root) and a server-name string.
//
// Properties, none of which a fixed table can cover:
//   - nothing panics, whatever the input;
//   - when VerifyLeaf says nil, an independent crypto/x509 verification of the
//     same bytes at the same instant also succeeds (the helper never accepts
//     what the standard library refuses), and the leaf has no SAN outside the
//     issuer's constraints;
//   - when ParseNames succeeds, the result is canonical (lower case, no
//     wildcard, loopback not mixed) and re-parsing it is a fixed point;
//   - every error is an *Error with a Problem code and a non-empty Detail.
func FuzzVerifyParsing(f *testing.F) {
	c := buildChain(f, labNames, testNow)
	// A chain whose SANs equal the one fuzzed name: the accepting path.
	one := buildChain(f, []string{"keyorix.lab.example"}, testNow)
	f.Add(one.leafDER, one.issuerDER, one.rootDER, "keyorix.lab.example")
	f.Add(c.leafDER, c.issuerDER, c.rootDER, "keyorix.lab.example")
	f.Add(c.leafDER, c.issuerDER, c.rootDER, "10.20.0.5")
	f.Add(c.leafDER, c.issuerDER, c.rootDER, "*.lab.example")
	f.Add(c.rootDER, c.issuerDER, c.leafDER, "localhost")
	f.Add([]byte{}, []byte{0x30, 0x00}, []byte("x"), "")
	f.Add(c.leafDER[:len(c.leafDER)/2], c.issuerDER, c.rootDER, "bücher.example")
	f.Add(c.leafDER, c.leafDER, c.leafDER, "::ffff:10.0.0.1")

	f.Fuzz(func(t *testing.T, leafDER, issuerDER, rootDER []byte, name string) {
		opts := VerifyOptions{Names: []string{name}, Now: fixedClock(testNow)}

		if n, err := ParseNames([]string{name}); err == nil {
			for _, s := range n.All() {
				if s != strings.ToLower(s) || strings.Contains(s, "*") || strings.HasPrefix(s, ".") {
					t.Fatalf("ParseNames(%q) returned a non-canonical name %q", name, s)
				}
			}
			again, err := ParseNames(n.All())
			if err != nil || strings.Join(again.All(), ",") != strings.Join(n.All(), ",") {
				t.Fatalf("ParseNames is not a fixed point for %q: %v -> %v (%v)", name, n.All(), again.All(), err)
			}
		} else {
			mustBeTyped(t, err)
		}

		if err := VerifyIssuer(issuerDER, rootDER, opts); err != nil {
			mustBeTyped(t, err)
		}

		err := VerifyLeaf([][]byte{leafDER, issuerDER}, rootDER, opts)
		if err != nil {
			mustBeTyped(t, err)
			return
		}
		// Accepted: the standard library must agree.
		leaf, e1 := x509.ParseCertificate(leafDER)
		issuer, e2 := x509.ParseCertificate(issuerDER)
		root, e3 := x509.ParseCertificate(rootDER)
		if e1 != nil || e2 != nil || e3 != nil {
			t.Fatalf("VerifyLeaf accepted certificates crypto/x509 cannot parse: %v %v %v", e1, e2, e3)
		}
		roots, inter := x509.NewCertPool(), x509.NewCertPool()
		roots.AddCert(root)
		inter.AddCert(issuer)
		n, _ := ParseNames([]string{name})
		if _, err := leaf.Verify(x509.VerifyOptions{
			Roots: roots, Intermediates: inter, CurrentTime: testNow,
			DNSName: n.All()[0], KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err != nil {
			t.Fatalf("VerifyLeaf accepted a chain crypto/x509 refuses: %v", err)
		}
		// The SAN list must be exactly the configured names plus loopback (ADR-126 2.3):
		// an independent restatement of the rule, not a call into checkExactSANs.
		wantDNS := map[string]bool{"localhost": true}
		for _, d := range n.DNS() {
			wantDNS[d] = true
		}
		gotDNS := map[string]bool{}
		for _, d := range leaf.DNSNames {
			gotDNS[strings.ToLower(d)] = true
			if !wantDNS[strings.ToLower(d)] {
				t.Fatalf("VerifyLeaf accepted a leaf that names %q, which is not a configured name", d)
			}
		}
		for d := range wantDNS {
			if !gotDNS[d] {
				t.Fatalf("VerifyLeaf accepted a leaf that does not cover %q", d)
			}
		}
		wantIP := []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
		wantIP = append(wantIP, n.IPs()...)
		for _, ip := range leaf.IPAddresses {
			ok := false
			for _, w := range wantIP {
				ok = ok || w.Equal(ip)
			}
			if !ok {
				t.Fatalf("VerifyLeaf accepted a leaf that names IP %s, which is not configured", ip)
			}
		}
		for _, w := range wantIP {
			ok := false
			for _, ip := range leaf.IPAddresses {
				ok = ok || w.Equal(ip)
			}
			if !ok {
				t.Fatalf("VerifyLeaf accepted a leaf that does not cover IP %s", w)
			}
		}
		if err := checkSANsInsideConstraints(leaf, []*x509.Certificate{issuer, root}); err != nil {
			t.Fatalf("VerifyLeaf accepted a leaf outside the CA constraints: %v", err)
		}
	})
}

func mustBeTyped(t *testing.T, err error) {
	t.Helper()
	p, ok := ProblemOf(err)
	if !ok || p == "" || err.Error() == "" {
		t.Fatalf("error is not a typed localca error with plain words: %#v", err)
	}
}
