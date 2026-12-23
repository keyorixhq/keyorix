package libconformance

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"testing"

	"github.com/digitorus/pkcs7"
)

func derSequence(t *testing.T, content []byte) []byte {
	t.Helper()
	b, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: content})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// nonMinimalLengthCert returns a valid Ed25519 leaf whose extensions field is
// replaced by a private-class element, a TBSCertificate field crypto/x509 does
// not know and skips, and whose length is written in the long form although it
// is below 128 (0x81 0x28 instead of 0x28). crypto/x509 never looks inside the
// skipped element, so it accepts the certificate, but the encoding is not valid
// DER and encoding/asn1 rejects it.
func nonMinimalLengthCert(t *testing.T) []byte {
	t.Helper()
	cert := getStrongPKI(t).leaves[leafEd25519].cert.Raw
	var outer, tbs asn1.RawValue
	if _, err := asn1.Unmarshal(cert, &outer); err != nil {
		t.Fatal(err)
	}
	tail, err := asn1.Unmarshal(outer.Bytes, &tbs)
	if err != nil {
		t.Fatal(err)
	}
	var fields []byte
	for rest := tbs.Bytes; len(rest) > 0; {
		var f asn1.RawValue
		if rest, err = asn1.Unmarshal(rest, &f); err != nil {
			t.Fatal(err)
		}
		if f.Class == asn1.ClassContextSpecific && f.Tag == 3 {
			continue // the extensions
		}
		fields = append(fields, f.FullBytes...)
	}
	fields = append(fields, 0xc3, 0x81, 0x28)
	fields = append(fields, make([]byte, 0x28)...)
	body := append(derSequence(t, fields), tail...)
	return derSequence(t, body)
}

// TestCheckDegenerateSkipsByteEqualityOnMalformedNesting pins a fuzzer finding
// about the oracle: for input that crypto/x509 accepts but whose nesting is not
// valid BER, the certificate bytes read back from the output may differ from
// the input (here the parser shortens the non-minimal length). checkDegenerate
// makes no byte-equality claim for such input; it still makes it for input that
// is well formed all the way down.
func TestCheckDegenerateSkipsByteEqualityOnMalformedNesting(t *testing.T) {
	in := nonMinimalLengthCert(t)
	if _, err := x509.ParseCertificates(in); err != nil {
		t.Fatalf("premise: crypto/x509 no longer accepts the input: %v", err)
	}
	if nestedBERWellFormed(in, 0) {
		t.Fatal("premise: nestedBERWellFormed accepts the malformed nesting")
	}
	out, err := pkcs7.DegenerateCertificate(append([]byte(nil), in...))
	if err != nil {
		t.Fatalf("DegenerateCertificate: %v", err)
	}
	p7, err := pkcs7.Parse(out)
	if err != nil || len(p7.Certificates) != 1 {
		t.Fatalf("premise: wrapped output no longer parses to one certificate: %v", err)
	}
	if bytes.Equal(p7.Certificates[0].Raw, in) {
		t.Fatal("premise: the parser no longer re-encodes the certificate; this test pins nothing")
	}
	if msg := checkDegenerate(realDegenerate, in, false); msg != "" {
		t.Errorf("oracle flags malformed-nesting input: %s", msg)
	}

	// the byte-equality claim is still made for well-formed input
	good := getStrongPKI(t).leaves[leafEd25519].cert.Raw
	if !nestedBERWellFormed(good, 0) {
		t.Fatal("nestedBERWellFormed rejects a well-formed certificate")
	}
	altered := func(c []byte) ([]byte, error) {
		cp := append([]byte(nil), c...)
		cp[len(cp)-1] ^= 1
		return pkcs7.DegenerateCertificate(cp)
	}
	if checkDegenerate(altered, good, false) == "" {
		t.Error("oracle no longer judges the certificate bytes of a well-formed input")
	}
}
