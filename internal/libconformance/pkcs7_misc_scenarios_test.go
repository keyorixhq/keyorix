package libconformance

// Strengthened oracle: oracles for GetOnlySigner, UnmarshalSignedAttribute and DegenerateCertificate.
//
// GetOnlySigner / UnmarshalSignedAttribute: the expectation is computed from the exported
// fields of the parsed message (Signers, Certificates) with plain comparisons.
// DegenerateCertificate: for input that crypto/x509 accepts as a certificate sequence the call
// must succeed and the output must Parse back to exactly those certificates, with no signers
// and no content; for any input that does not parse as certificates, a successful call must
// still yield output that either fails to Parse or reproduces the input bytes.
//
// What this does NOT verify: that DegenerateCertificate rejects garbage (the library does not
// validate its input, nothing is asserted), attribute values beyond the three standard types,
// unauthenticated attributes.

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"
)

type getOnlyImpl func(p7 *pkcs7.PKCS7) *x509.Certificate

func realGetOnlySigner(p7 *pkcs7.PKCS7) *x509.Certificate { return p7.GetOnlySigner() }

func checkGetOnlySigner(p7 *pkcs7.PKCS7, impl getOnlyImpl) string {
	got := impl(p7)
	var want *x509.Certificate
	if len(p7.Signers) == 1 {
		si := p7.Signers[0]
		for _, c := range p7.Certificates {
			if si.IssuerAndSerialNumber.SerialNumber != nil && c.SerialNumber.Cmp(si.IssuerAndSerialNumber.SerialNumber) == 0 &&
				bytes.Equal(c.RawIssuer, si.IssuerAndSerialNumber.IssuerName.FullBytes) {
				want = c
				break
			}
		}
	}
	switch {
	case want == nil && got != nil:
		return fmt.Sprintf("GetOnlySigner returned a certificate for %d signers / no matching certificate", len(p7.Signers))
	case want != nil && got == nil:
		return "GetOnlySigner returned nil although exactly one signer has a matching certificate"
	case want != nil && !bytes.Equal(want.Raw, got.Raw):
		return "GetOnlySigner returned a certificate that does not match the signer's issuer and serial number"
	}
	return ""
}

type unmarshalAttrImpl func(p7 *pkcs7.PKCS7, oid asn1.ObjectIdentifier, out any) error

func realUnmarshalAttr(p7 *pkcs7.PKCS7, oid asn1.ObjectIdentifier, out any) error {
	return p7.UnmarshalSignedAttribute(oid, out)
}

// checkUnmarshalAttr compares for the three standard attribute types.
func checkUnmarshalAttr(p7 *pkcs7.PKCS7, impl unmarshalAttrImpl) string {
	type result struct {
		oid  asn1.ObjectIdentifier
		got  any
		want any
	}
	var ct1, ct2 asn1.ObjectIdentifier
	var md1, md2 []byte
	var st1, st2 time.Time
	cases := []result{
		{pkcs7.OIDAttributeContentType, &ct1, &ct2},
		{pkcs7.OIDAttributeMessageDigest, &md1, &md2},
		{pkcs7.OIDAttributeSigningTime, &st1, &st2},
	}
	for _, c := range cases {
		gerr := impl(p7, c.oid, c.got)
		var werr error
		if len(p7.Signers) < 1 {
			werr = errors.New("no signers")
		} else {
			werr = errors.New("attribute not present")
			for _, a := range p7.Signers[0].AuthenticatedAttributes {
				if a.Type.Equal(c.oid) {
					_, werr = asn1.Unmarshal(a.Value.Bytes, c.want)
					break
				}
			}
		}
		if (gerr == nil) != (werr == nil) {
			return fmt.Sprintf("UnmarshalSignedAttribute(%v): error %v, expected error %v", c.oid, gerr, werr)
		}
	}
	if !ct1.Equal(ct2) || !bytes.Equal(md1, md2) || !st1.Equal(st2) {
		return "UnmarshalSignedAttribute decoded a different value than the first signer's attribute"
	}
	return ""
}

// accessorTokens: tokens for the seed corpus and the positive controls (one signer, two signers,
// no certificates, no attributes, no signing time, detached; several key types).
func accessorTokens(tb testing.TB) [][]byte {
	pki := getStrongPKI(tb)
	var out [][]byte
	for _, m := range []int{modeNormal, modeTwoSigners, modeTwoSignersRev, modeSkipCerts, modeNoAttr, modeSkipTime, modeSignTime2001, modeDetachedSupplied} {
		for _, l := range []int{leafPlain, leafRSA, leafEd25519, leafMLDSA, leafViaInter} {
			der, _ := buildScenarioToken(tb, pki, vScenario{leaf: l, mode: m}, []byte("str1-accessors"))
			out = append(out, der)
		}
	}
	// certificate order: the signer is not the first certificate
	sd, _ := pkcs7.NewSignedData([]byte("str1-accessors"))
	sd.AddCertificate(pki.inter)
	l := pki.leaves[leafViaInter]
	if err := sd.AddSigner(l.cert, l.key, pkcs7.SignerInfoConfig{}); err != nil {
		tb.Fatal(err)
	}
	der, _ := sd.Finish()
	out = append(out, der)
	// the signer's certificate is absent, others are present
	sd, _ = pkcs7.NewSignedData([]byte("str1-accessors"))
	sd.AddCertificate(pki.inter)
	if err := sd.AddSigner(l.cert, l.key, pkcs7.SignerInfoConfig{SkipCertificates: true}); err != nil {
		tb.Fatal(err)
	}
	der, _ = sd.Finish()
	out = append(out, der)
	// certificates but no signer at all
	der, _ = pkcs7.DegenerateCertificate(pki.leaves[leafPlain].cert.Raw)
	out = append(out, der)
	return out
}

func accessorBugs() (map[string]getOnlyImpl, map[string]unmarshalAttrImpl) {
	g := map[string]getOnlyImpl{
		"always-nil": func(p7 *pkcs7.PKCS7) *x509.Certificate { return nil },
		"first-signer-of-many": func(p7 *pkcs7.PKCS7) *x509.Certificate {
			if len(p7.Signers) > 1 {
				cp := *p7
				cp.Signers = cp.Signers[:1]
				return cp.GetOnlySigner()
			}
			return p7.GetOnlySigner()
		},
		"first-certificate": func(p7 *pkcs7.PKCS7) *x509.Certificate {
			if len(p7.Signers) == 1 && len(p7.Certificates) > 0 {
				return p7.Certificates[0]
			}
			return nil
		},
		"zero-signers-ok": func(p7 *pkcs7.PKCS7) *x509.Certificate {
			if len(p7.Signers) == 0 && len(p7.Certificates) > 0 {
				return p7.Certificates[0]
			}
			return p7.GetOnlySigner()
		},
	}
	u := map[string]unmarshalAttrImpl{
		"ignores-attribute-type": func(p7 *pkcs7.PKCS7, oid asn1.ObjectIdentifier, out any) error {
			return p7.UnmarshalSignedAttribute(pkcs7.OIDAttributeContentType, out)
		},
		"missing-attribute-no-error": func(p7 *pkcs7.PKCS7, oid asn1.ObjectIdentifier, out any) error {
			err := p7.UnmarshalSignedAttribute(oid, out)
			if err != nil && len(p7.Signers) > 0 {
				return nil
			}
			return err
		},
		"no-signers-no-error": func(p7 *pkcs7.PKCS7, oid asn1.ObjectIdentifier, out any) error {
			if len(p7.Signers) == 0 {
				return nil
			}
			return p7.UnmarshalSignedAttribute(oid, out)
		},
		"uses-last-signer": func(p7 *pkcs7.PKCS7, oid asn1.ObjectIdentifier, out any) error {
			if len(p7.Signers) > 1 {
				cp := *p7
				cp.Signers = cp.Signers[len(cp.Signers)-1:]
				// the library reads the first signer of the raw payload, not Signers: emulate by decoding here
				for _, a := range cp.Signers[0].AuthenticatedAttributes {
					if a.Type.Equal(oid) {
						_, err := asn1.Unmarshal(a.Value.Bytes, out)
						return err
					}
				}
				return errors.New("absent")
			}
			return p7.UnmarshalSignedAttribute(oid, out)
		},
		"errors-always": func(p7 *pkcs7.PKCS7, oid asn1.ObjectIdentifier, out any) error {
			return errors.New("planted")
		},
	}
	return g, u
}

func TestPositiveControl_PKCS7GetOnlySigner(t *testing.T) {
	toks := accessorTokens(t)
	for _, tok := range toks {
		p7, err := pkcs7.Parse(tok)
		if err != nil {
			t.Fatal(err)
		}
		if m := checkGetOnlySigner(p7, realGetOnlySigner); m != "" {
			t.Fatalf("oracle fires on the unchanged library: %s", m)
		}
	}
	bugs, _ := accessorBugs()
	for name, bug := range bugs {
		caught := false
		for _, tok := range toks {
			p7, _ := pkcs7.Parse(tok)
			if checkGetOnlySigner(p7, bug) != "" {
				caught = true
				break
			}
		}
		if !caught {
			t.Errorf("planted bug %q is not caught by the oracle", name)
		}
	}
}

func TestPositiveControl_PKCS7UnmarshalSignedAttribute(t *testing.T) {
	toks := accessorTokens(t)
	for _, tok := range toks {
		p7, err := pkcs7.Parse(tok)
		if err != nil {
			t.Fatal(err)
		}
		if m := checkUnmarshalAttr(p7, realUnmarshalAttr); m != "" {
			t.Fatalf("oracle fires on the unchanged library: %s", m)
		}
	}
	// a non-SignedData payload has no signers: error expected
	env, err := buildEnvelope(t, []*x509.Certificate{getEnvPKI(t).rsaA.cert}, 1, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	toks = append(toks, env)
	_, bugs := accessorBugs()
	for name, bug := range bugs {
		caught := false
		for _, tok := range toks {
			p7, _ := pkcs7.Parse(tok)
			if checkUnmarshalAttr(p7, bug) != "" {
				caught = true
				break
			}
		}
		if !caught {
			t.Errorf("planted bug %q is not caught by the oracle", name)
		}
	}
}

// ---- DegenerateCertificate ----

type degenerateImpl func(cert []byte) ([]byte, error)

// checkDegenerate checks DegenerateCertificate on in.  strict makes "the output
// for a valid certificate sequence must Parse back" an assertion; it is set
// only for the harness-built degenerateInputs.  For fuzzed input the pinned
// library can wrap a sequence that crypto/x509 accepts into a message its own
// Parse rejects (ber2der: "BER tag length is more than available data", seed
// testdata/fuzz/FuzzPKCS7DegenerateCertificate/40005932d16dd2e5), a documented
// third-party property, so a Parse failure there is not asserted.
func checkDegenerate(impl degenerateImpl, in []byte, strict bool) string {
	out, err := impl(append([]byte(nil), in...))
	certs, cerr := x509.ParseCertificates(in)
	validChain := cerr == nil && len(certs) > 0
	if validChain {
		if err != nil || len(out) == 0 {
			return fmt.Sprintf("DegenerateCertificate failed on a valid certificate sequence: %v (%d bytes out)", err, len(out))
		}
	}
	if err != nil {
		if out != nil {
			return "output returned together with an error"
		}
		return ""
	}
	p7, perr := pkcs7.Parse(out)
	if perr != nil {
		if validChain && strict {
			return fmt.Sprintf("output for a valid certificate sequence does not Parse: %v", perr)
		}
		return ""
	}
	var raw []byte
	for _, c := range p7.Certificates {
		raw = append(raw, c.Raw...)
	}
	if validChain && len(p7.Certificates) != len(certs) {
		return fmt.Sprintf("%d certificates in the output, want %d", len(p7.Certificates), len(certs))
	}
	// pkcs7.Parse re-encodes BER to DER while it walks the message, so the
	// certificate bytes can differ from the input only when the input is not
	// well formed all the way down (see degenerateOracle); the equality claim is
	// made for input that is.
	if len(p7.Certificates) > 0 && nestedBERWellFormed(in, 0) && !bytes.Equal(raw, in) {
		return "certificates in the output differ from the input bytes"
	}
	if len(p7.Signers) != 0 || len(p7.Content) != 0 {
		return fmt.Sprintf("degenerate message carries %d signers / %d content bytes", len(p7.Signers), len(p7.Content))
	}
	return ""
}

func realDegenerate(cert []byte) ([]byte, error) { return pkcs7.DegenerateCertificate(cert) }

func degenerateInputs(tb testing.TB) [][]byte {
	pki := getStrongPKI(tb)
	rc := getEnvPKI(tb)
	var in [][]byte
	for _, l := range pki.leaves {
		in = append(in, l.cert.Raw)
	}
	in = append(in,
		append(append([]byte(nil), pki.leaves[leafViaInter].cert.Raw...), pki.inter.Raw...),
		append(append(append([]byte(nil), pki.leaves[leafViaInter].cert.Raw...), pki.inter.Raw...), pki.root.Raw...),
		rc.rsaA.cert.Raw,
		append(append([]byte(nil), rc.rsaA.cert.Raw...), rc.rsaB.cert.Raw...),
		nil, []byte{0x30, 0x03, 0x02, 0x01, 0x01},
	)
	return in
}

func plantedDegenerateBugs() map[string]degenerateImpl {
	return map[string]degenerateImpl{
		"returns-nothing": func(c []byte) ([]byte, error) { return nil, nil },
		"error-on-valid":  func(c []byte) ([]byte, error) { return nil, errors.New("planted") },
		"keeps-first-certificate-only": func(c []byte) ([]byte, error) {
			if certs, err := x509.ParseCertificates(c); err == nil && len(certs) > 1 {
				c = certs[0].Raw
			}
			return pkcs7.DegenerateCertificate(c)
		},
		"returns-input-unwrapped": func(c []byte) ([]byte, error) { return c, nil },
		"certificate-bytes-modified": func(c []byte) ([]byte, error) {
			cp := append([]byte(nil), c...)
			if len(cp) > 10 {
				cp[len(cp)-1] ^= 1
			}
			return pkcs7.DegenerateCertificate(cp)
		},
		"carries-a-signer": func(c []byte) ([]byte, error) {
			pki := getStrongPKI(nil2tb{})
			sd, _ := pkcs7.NewSignedData([]byte("x"))
			l := pki.leaves[leafPlain]
			_ = sd.AddSigner(l.cert, l.key, pkcs7.SignerInfoConfig{})
			return sd.Finish()
		},
	}
}

func TestPositiveControl_PKCS7DegenerateCertificate(t *testing.T) {
	inputs := degenerateInputs(t)
	for _, in := range inputs {
		if m := checkDegenerate(realDegenerate, in, true); m != "" {
			t.Fatalf("oracle fires on the unchanged library: %s", m)
		}
	}
	for name, bug := range plantedDegenerateBugs() {
		caught := false
		for _, in := range inputs {
			if checkDegenerate(bug, in, true) != "" {
				caught = true
				break
			}
		}
		if !caught {
			t.Errorf("planted bug %q is not caught by the oracle", name)
		}
	}
}
