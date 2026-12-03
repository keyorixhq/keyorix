package localca

import (
	"crypto/x509"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

func optsAt(now time.Time, names []string) VerifyOptions {
	return VerifyOptions{Names: names, Now: func() time.Time { return now }}
}

// leafFor signs a leaf for names (after mutate) with the chain's issuer key.
func (c *testChain) leafFor(t *testing.T, names []string, life time.Duration, mutate func(*x509.Certificate)) []byte {
	t.Helper()
	lt, err := LeafTemplate(names, testNow, life)
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(lt)
	}
	_, der := sign(t, lt, c.issuer, &genKey(t).PublicKey, c.issuerKey)
	return der
}

// issuerWith re-signs the issuer with the root key after mutating its template.
func (c *testChain) issuerWith(t *testing.T, names []string, mutate func(*x509.Certificate)) []byte {
	t.Helper()
	it, err := IssuerTemplate(names, testNow, 0)
	if err != nil {
		t.Fatal(err)
	}
	mutate(it)
	_, der := sign(t, it, c.root, &c.issuerKey.PublicKey, c.rootKey)
	return der
}

func TestVerifyLeaf_Valid(t *testing.T) {
	c := buildChain(t, labNames, testNow)
	for name, chain := range map[string][][]byte{
		"leaf and issuer":       {c.leafDER, c.issuerDER},
		"leaf, issuer and root": {c.leafDER, c.issuerDER, c.rootDER},
		"root first is ignored": {c.leafDER, c.rootDER, c.issuerDER},
	} {
		t.Run(name, func(t *testing.T) {
			if err := VerifyLeaf(chain, c.rootDER, optsAt(testNow.Add(24*time.Hour), labNames)); err != nil {
				t.Fatalf("a valid chain must verify: %v", err)
			}
		})
	}
}

func TestVerifyLeaf_Rejections(t *testing.T) {
	c := buildChain(t, labNames, testNow)
	other := buildChain(t, labNames, testNow) // an unrelated private CA with the same names
	now := testNow.Add(time.Hour)

	longLeaf := c.leafFor(t, labNames, 10*365*24*time.Hour, nil)

	cases := []struct {
		name   string
		chain  [][]byte
		root   []byte
		opts   VerifyOptions
		want   Problem
		detail string // substring of the plain-words detail, optional
	}{
		{"no names configured", [][]byte{c.leafDER, c.issuerDER}, c.rootDER, optsAt(now, nil), ProblemNamesEmpty, ""},
		{"wildcard in configured names", [][]byte{c.leafDER, c.issuerDER}, c.rootDER, optsAt(now, []string{"*.lab.example"}), ProblemNameWildcard, ""},

		{"clock before the build floor", [][]byte{c.leafDER, c.issuerDER}, c.rootDER, optsAt(time.Date(1970, 1, 1, 0, 0, 5, 0, time.UTC), labNames), ProblemClockImplausible, "system clock"},
		{"clock before an explicit build date", [][]byte{c.leafDER, c.issuerDER}, c.rootDER,
			VerifyOptions{Names: labNames, Now: func() time.Time { return now }, BuildDate: "2030-01-01T00:00:00Z"}, ProblemClockImplausible, ""},

		{"leaf expired", [][]byte{c.leafDER, c.issuerDER}, c.rootDER, optsAt(testNow.Add(DefaultLeafLifetime+time.Minute), labNames), ProblemExpired, "expired"},
		{"leaf not yet valid", [][]byte{c.leafDER, c.issuerDER}, c.rootDER, optsAt(testNow.Add(-2*time.Hour), labNames), ProblemNotYetValid, "not valid until"},
		{"CA expired while leaf is not", [][]byte{longLeaf, c.issuerDER}, c.rootDER, optsAt(testNow.Add(DefaultCALifetime+24*time.Hour), labNames), ProblemExpired, ""},

		{"issuer missing from the chain", [][]byte{c.leafDER}, c.rootDER, optsAt(now, labNames), ProblemNotChained, ""},
		{"empty chain", nil, c.rootDER, optsAt(now, labNames), ProblemMalformedCert, ""},
		{"chain too long", [][]byte{c.leafDER, c.issuerDER, c.rootDER, c.rootDER, c.rootDER}, c.rootDER, optsAt(now, labNames), ProblemMalformedCert, ""},
		{"a different private CA's root", [][]byte{c.leafDER, c.issuerDER}, other.rootDER, optsAt(now, labNames), ProblemNotChained, ""},
		{"a different private CA's leaf", [][]byte{other.leafDER, other.issuerDER}, c.rootDER, optsAt(now, labNames), ProblemNotChained, ""},
		{"garbage leaf", [][]byte{[]byte("not a certificate")}, c.rootDER, optsAt(now, labNames), ProblemMalformedCert, "server certificate"},
		{"garbage issuer", [][]byte{c.leafDER, {0x30, 0x03, 0x01}}, c.rootDER, optsAt(now, labNames), ProblemMalformedCert, ""},
		{"garbage root", [][]byte{c.leafDER, c.issuerDER}, []byte{1, 2, 3}, optsAt(now, labNames), ProblemMalformedCert, "root"},

		{"leaf for a name outside the constraints",
			[][]byte{c.leafFor(t, []string{"evil.example"}, 0, nil), c.issuerDER}, c.rootDER, optsAt(now, []string{"evil.example"}), ProblemNameOutsideCA, ""},
		{"leaf for another name than configured but inside constraints is not covered",
			[][]byte{c.leafFor(t, []string{"keyorix.lab.example"}, 0, nil), c.issuerDER}, c.rootDER, optsAt(now, labNames), ProblemNameNotCovered, "10.20.0.5"},
		{"leaf with an extra name inside the constraints",
			[][]byte{c.leafFor(t, []string{"keyorix.lab.example", "10.20.0.5", "sub.keyorix.lab.example"}, 0, nil), c.issuerDER}, c.rootDER, optsAt(now, labNames), ProblemNameNotConfigured, "sub.keyorix.lab.example"},
		{"leaf with a URI name",
			[][]byte{c.leafFor(t, labNames, 0, func(l *x509.Certificate) { l.URIs = []*url.URL{{Scheme: "https", Host: "keyorix.lab.example"}} }), c.issuerDER}, c.rootDER, optsAt(now, labNames), ProblemNameOutsideCA, ""},
		{"leaf with an e-mail name",
			[][]byte{c.leafFor(t, labNames, 0, func(l *x509.Certificate) { l.EmailAddresses = []string{"a@keyorix.lab.example"} }), c.issuerDER}, c.rootDER, optsAt(now, labNames), ProblemNameOutsideCA, ""},
		{"leaf for clients only",
			[][]byte{c.leafFor(t, labNames, 0, func(l *x509.Certificate) { l.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }), c.issuerDER}, c.rootDER, optsAt(now, labNames), ProblemWrongKeyUsage, ""},
		{"leaf marked as a CA",
			[][]byte{c.leafFor(t, labNames, 0, func(l *x509.Certificate) { l.IsCA = true; l.KeyUsage |= x509.KeyUsageCertSign }), c.issuerDER}, c.rootDER, optsAt(now, labNames), ProblemWrongKeyUsage, "certificate authority"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := VerifyLeaf(tc.chain, tc.root, tc.opts)
			if !IsProblem(err, tc.want) {
				t.Fatalf("error = %v, want problem %q", err, tc.want)
			}
			if tc.detail != "" && !strings.Contains(err.Error(), tc.detail) {
				t.Fatalf("detail %q should mention %q", err.Error(), tc.detail)
			}
			if err.Error() == "" {
				t.Fatal("empty detail")
			}
		})
	}
}

// The own SAN-in-constraints helper must refuse on its own, without leaning on
// crypto/x509: it is the second, independent implementation of the rule.
func TestCheckSANsInsideConstraints_Independent(t *testing.T) {
	c := buildChain(t, labNames, testNow)
	good, _ := parseLeaf(t, c.leafFor(t, labNames, 0, nil))
	if err := checkSANsInsideConstraints(good, []*x509.Certificate{c.issuer, c.root}); err != nil {
		t.Fatalf("good leaf: %v", err)
	}
	for _, names := range [][]string{{"evil.example"}, {"10.20.0.6"}, {"keyorix.lab.example", "2001:db8::1"}} {
		bad, _ := parseLeaf(t, c.leafFor(t, names, 0, nil))
		err := checkSANsInsideConstraints(bad, []*x509.Certificate{c.issuer, c.root})
		if !IsProblem(err, ProblemNameOutsideCA) {
			t.Fatalf("%v: error = %v, want name-outside-constraints", names, err)
		}
	}
	// Constraint checked against every CA above the leaf, not just the nearest.
	narrow := *c.root
	narrow.PermittedDNSDomains = []string{"localhost"}
	leaf, _ := parseLeaf(t, c.leafDER)
	if err := checkSANsInsideConstraints(leaf, []*x509.Certificate{c.issuer, &narrow}); !IsProblem(err, ProblemNameOutsideCA) {
		t.Fatalf("a narrower root constraint must also bite, got %v", err)
	}
}

func parseLeaf(t *testing.T, der []byte) (*x509.Certificate, error) {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c, nil
}

func TestDNSPermitted(t *testing.T) {
	cases := []struct {
		name string
		perm []string
		want bool
	}{
		{"keyorix.lab.example", []string{"keyorix.lab.example"}, true},
		{"KEYORIX.lab.example", []string{"keyorix.lab.example"}, true},
		{"a.keyorix.lab.example", []string{"keyorix.lab.example"}, true},
		{"notkeyorix.lab.example", []string{"keyorix.lab.example"}, false},
		{"lab.example", []string{"keyorix.lab.example"}, false},
		{"keyorix.lab.example.evil.com", []string{"keyorix.lab.example"}, false},
		{"anything.example", nil, false},
		{"anything.example", []string{""}, false},
	}
	for _, tc := range cases {
		if got := dnsPermitted(tc.name, tc.perm); got != tc.want {
			t.Errorf("dnsPermitted(%q, %v) = %v, want %v", tc.name, tc.perm, got, tc.want)
		}
	}
}

func TestIPPermitted(t *testing.T) {
	_, n, _ := net.ParseCIDR("10.20.0.5/32")
	if !ipPermitted(net.ParseIP("10.20.0.5"), []*net.IPNet{n}) {
		t.Error("10.20.0.5 must be inside 10.20.0.5/32")
	}
	if ipPermitted(net.ParseIP("10.20.0.6"), []*net.IPNet{n}) {
		t.Error("10.20.0.6 must be outside 10.20.0.5/32")
	}
	if ipPermitted(net.ParseIP("10.20.0.5"), nil) {
		t.Error("no ranges permit nothing")
	}
}

func TestVerifyIssuer(t *testing.T) {
	c := buildChain(t, labNames, testNow)
	now := testNow.Add(time.Hour)
	other := buildChain(t, labNames, testNow)

	if err := VerifyIssuer(c.issuerDER, c.rootDER, optsAt(now, labNames)); err != nil {
		t.Fatalf("valid issuer: %v", err)
	}

	cases := []struct {
		name   string
		issuer []byte
		root   []byte
		opts   VerifyOptions
		want   Problem
	}{
		{"no names", c.issuerDER, c.rootDER, optsAt(now, nil), ProblemNamesEmpty},
		{"implausible clock", c.issuerDER, c.rootDER, optsAt(time.Unix(0, 0), labNames), ProblemClockImplausible},
		{"issuer expired", c.issuerDER, c.rootDER, optsAt(testNow.Add(DefaultCALifetime+time.Hour), labNames), ProblemExpired},
		{"issuer not yet valid", c.issuerDER, c.rootDER, optsAt(testNow.Add(-2*time.Hour), labNames), ProblemNotYetValid},
		{"issuer from another root", other.issuerDER, c.rootDER, optsAt(now, labNames), ProblemNotChained},
		{"garbage issuer", []byte("x"), c.rootDER, optsAt(now, labNames), ProblemMalformedCert},
		{"names added after the CA was created", c.issuerDER, c.rootDER, optsAt(now, []string{"keyorix.lab.example", "10.20.0.5", "new.lab.example"}), ProblemNameOutsideCA},
		{"issuer permits a broader name",
			c.issuerWith(t, labNames, func(i *x509.Certificate) { i.PermittedDNSDomains = append(i.PermittedDNSDomains, "example") }), c.rootDER, optsAt(now, labNames), ProblemIssuerInvalid},
		{"issuer has no IP ranges",
			c.issuerWith(t, labNames, func(i *x509.Certificate) { i.PermittedIPRanges = nil }), c.rootDER, optsAt(now, labNames), ProblemNameOutsideCA},
		{"issuer constraints not critical",
			c.issuerWith(t, labNames, func(i *x509.Certificate) { i.PermittedDNSDomainsCritical = false }), c.rootDER, optsAt(now, labNames), ProblemIssuerInvalid},
		{"issuer can mint a CA (path length 1)",
			c.issuerWith(t, labNames, func(i *x509.Certificate) { i.MaxPathLen, i.MaxPathLenZero = 1, false }), c.rootDER, optsAt(now, labNames), ProblemIssuerInvalid},
		{"issuer with an excluded subtree",
			c.issuerWith(t, labNames, func(i *x509.Certificate) { i.ExcludedDNSDomains = []string{"x.example"} }), c.rootDER, optsAt(now, labNames), ProblemIssuerInvalid},
		{"issuer without EKU limit",
			c.issuerWith(t, labNames, func(i *x509.Certificate) { i.ExtKeyUsage = nil }), c.rootDER, optsAt(now, labNames), ProblemWrongKeyUsage},
		{"issuer for clients",
			c.issuerWith(t, labNames, func(i *x509.Certificate) { i.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }), c.rootDER, optsAt(now, labNames), ProblemWrongKeyUsage},
		{"issuer is not a CA",
			c.issuerWith(t, labNames, func(i *x509.Certificate) {
				i.IsCA, i.MaxPathLen, i.MaxPathLenZero = false, 0, false
				i.KeyUsage = x509.KeyUsageDigitalSignature
			}), c.rootDER, optsAt(now, labNames), ProblemIssuerInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := VerifyIssuer(tc.issuer, tc.root, tc.opts)
			if !IsProblem(err, tc.want) {
				t.Fatalf("error = %v, want problem %q", err, tc.want)
			}
		})
	}
}

func TestVerifyIssuer_RootShape(t *testing.T) {
	c := buildChain(t, labNames, testNow)
	now := testNow.Add(time.Hour)
	// A root with MaxPathLen 2 (could root a deeper hierarchy) is refused.
	rt, err := RootTemplate(labNames, testNow, 0)
	if err != nil {
		t.Fatal(err)
	}
	rt.MaxPathLen = 2
	root2, root2DER := sign(t, rt, rt, &c.rootKey.PublicKey, c.rootKey)
	it, err := IssuerTemplate(labNames, testNow, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, issuer2DER := sign(t, it, root2, &c.issuerKey.PublicKey, c.rootKey)
	if err := VerifyIssuer(issuer2DER, root2DER, optsAt(now, labNames)); !IsProblem(err, ProblemIssuerInvalid) {
		t.Fatalf("root with MaxPathLen 2: error = %v", err)
	}
}

func TestFingerprint(t *testing.T) {
	got := Fingerprint([]byte("abc"))
	want := "SHA256:BA:78:16:BF:8F:01:CF:EA:41:41:40:DE:5D:AE:22:23:B0:03:61:A3:96:17:7A:9C:B4:10:FF:61:F2:00:15:AD"
	if got != want {
		t.Fatalf("Fingerprint = %s, want %s", got, want)
	}
}
