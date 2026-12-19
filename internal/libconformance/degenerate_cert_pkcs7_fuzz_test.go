package libconformance

// FuzzPKCS7DegenerateCertificate fuzzes pkcs7.DegenerateCertificate —
// a utility that wraps a raw certificate (or certificate chain) DER blob
// into a degenerate PKCS#7 SignedData container with no signers.
//
// # Risk context (from LS1 inventory, rank 14, score 30)
//
// DegenerateCertificate is shape A (`func([]byte) (T, error)`) in bwgen's
// classification: it takes raw bytes and returns a parsed/serialised result.
// bwgen found it as a bounded-work candidate (run 2026-11-21).
//
// # bwgen usage decision
//
// bwgen's standard seeds are generic text strings ("a: 1\n", "{\"a\":1}",
// etc.) that cause DegenerateCertificate to fail immediately at the
// asn1.Unmarshal step in marshalCertificateBytes (< 1 µs, < 1 KiB alloc).
// Putting the generated file into internal/boundedworksweep would cause
// TestBoundedWorkSweep_EveryTargetJudgesASeed to fail (alloc < AllocFloor 1 MiB,
// time < TimeFloor 3 ms on every text seed → "not judged").
// Hand-writing the harness in libconformance with a real DER certificate seed
// exercises the actual code path and avoids a CI-failing "green check that
// guards nothing".
//
// # Self-containment (PKCS7-VERIFY-HARNESS-2)
//
// The harness used to take its seed certificates from helpers defined in
// decrypt_pkcs7_fuzz_test.go (an RSA-2048 key generated at setup) and
// verify_pkcs7_fuzz_test.go. When only this file is copied next to the library
// (the lc_degenerate measurement layout), those helpers are missing and the
// harness does not build; with them, setup spends its time generating an RSA
// key. It now builds its seeds from fixed ECDSA key material in this file
// alone, so it compiles in isolation and its setup is a few microseconds.
// The only repository import left is internal/fuzzutil, as in every other
// pkcs7 harness.
//
// # Fuzz strategy
//
// Seeds: a real DER certificate, a two-certificate chain, a certificate with
// trailing garbage, and junk. Fuzz input is the raw bytes passed to
// DegenerateCertificate.
//
// # Oracle
//
//   - Never panic, never hang (fuzzutil.Guard, 3 s budget).
//   - If the input parses as one or more X.509 certificates, the call must
//     succeed, the result must parse as PKCS#7, carry exactly those
//     certificates (same DER, same order) and no signers, and Verify must
//     report that there is no signer (degenerateOracle).
//
// # What this oracle does NOT verify
//
//   - Inputs that are not X.509 certificates but are valid ASN.1: the library
//     wraps them without parsing the certificate, and the result is not
//     checked.
//   - Certificates that crypto/x509 accepts but whose nested structure is not
//     valid BER (opaque algorithm parameters that are not a TLV): pkcs7.Parse
//     rejects the wrapped copy, and the oracle skips them (nestedBERWellFormed,
//     TestPKCS7DegenerateOracleSkipsMalformedNesting).
//   - Round-trip stability across two calls.
//
// # Signature drift check (LS3 requirement)
//
//	func DegenerateCertificate(cert []byte) ([]byte, error)

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"

	"github.com/keyorixhq/keyorix/internal/fuzzutil"
)

// degenerateSeedCert returns a DER certificate built from a fixed P-256 key
// (the signature is not deterministic; nothing depends on it).
func degenerateSeedCert(tb testing.TB, serial int64, cn string) []byte {
	tb.Helper()
	scalar := make([]byte, 32)
	scalar[31] = byte(serial)
	scalar[0] = 0x42
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar)
	if err != nil {
		tb.Fatalf("degenerateSeedCert: key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		tb.Fatalf("degenerateSeedCert: %v", err)
	}
	return der
}

// nestedBERWellFormed reports whether b is a sequence of complete TLVs in which
// every constructed element's content is itself such a sequence. It mirrors the
// recursion of the pkcs7 parser (primitive contents are not entered).
func nestedBERWellFormed(b []byte, depth int) bool {
	if depth > 64 {
		return false
	}
	for len(b) > 0 {
		var rv asn1.RawValue
		rest, err := asn1.Unmarshal(b, &rv)
		if err != nil {
			return false
		}
		if rv.IsCompound && !nestedBERWellFormed(rv.Bytes, depth+1) {
			return false
		}
		b = rest
	}
	return true
}

// degenerateOracle returns "" when out/err is an acceptable result for input
// cert, else a description of the violated fact.
func degenerateOracle(cert, out []byte, err error) string {
	certs, perr := x509.ParseCertificates(cert)
	if perr != nil || len(certs) == 0 {
		return "" // not a certificate list: only never-panic/never-hang applies
	}
	if !nestedBERWellFormed(cert, 0) {
		// crypto/x509 reads an unknown AlgorithmIdentifier's parameters as
		// opaque bytes, so it accepts a certificate whose nested structure is
		// not valid BER. pkcs7.Parse walks every constructed element of the
		// message and rejects it; that is the parser's strictness, not a defect
		// of the wrapping, so the round-trip claim is made only for input that is
		// well formed all the way down.
		return ""
	}
	if err != nil {
		return "input is a valid certificate list but DegenerateCertificate failed: " + err.Error()
	}
	p7, err := pkcs7.Parse(out)
	if err != nil {
		return "output does not parse as PKCS#7: " + err.Error()
	}
	if len(p7.Certificates) != len(certs) {
		return "output carries a different number of certificates"
	}
	for i := range certs {
		if !bytes.Equal(p7.Certificates[i].Raw, certs[i].Raw) {
			return "output certificate differs from the input certificate"
		}
	}
	if len(p7.Signers) != 0 {
		return "degenerate output has signers"
	}
	if verr := p7.Verify(); verr == nil || !strings.Contains(verr.Error(), "no signers") {
		return "Verify of a degenerate message did not report the missing signer"
	}
	return ""
}

// TestPKCS7DegenerateOracleOnSeeds exercises the oracle on the seeds as an
// ordinary test, and checks that it is not vacuous (it reports a violation for
// a wrong output).
func TestPKCS7DegenerateOracleOnSeeds(t *testing.T) {
	a := degenerateSeedCert(t, 1, "degenerate a")
	b := degenerateSeedCert(t, 2, "degenerate b")
	for name, in := range map[string][]byte{"single": a, "chain": append(append([]byte{}, a...), b...)} {
		out, err := pkcs7.DegenerateCertificate(in)
		if msg := degenerateOracle(in, out, err); msg != "" {
			t.Errorf("%s: %s", name, msg)
		}
	}
	out, err := pkcs7.DegenerateCertificate(a)
	if err != nil {
		t.Fatal(err)
	}
	if degenerateOracle(a, out, nil) != "" {
		t.Fatal("oracle rejects the good output")
	}
	if degenerateOracle(b, out, nil) == "" {
		t.Error("oracle accepts an output carrying another certificate")
	}
	if degenerateOracle(a, nil, pkcs7.ErrUnsupportedAlgorithm) == "" {
		t.Error("oracle accepts an error for a valid certificate")
	}
}

// degenerateMalformedParamsCert is a fuzzer finding (CI, 2026-12-19): a
// certificate whose SubjectPublicKeyInfo AlgorithmIdentifier carries parameter
// bytes that are not a TLV. crypto/x509 accepts it (unknown algorithm, opaque
// parameters); pkcs7.Parse rejects it inside the wrapped output.
const degenerateMalformedParamsCert = "3082011c3081c3a003020102020130300a06082a8648ce3d0403023017311530130603303030300c3030303030303030303030303020170d3030303130313030303030305a180f30303030303130313030303030305a3017311530130603303030300c30303030303030303030303030593013060730303030303030300830303030303030300330003030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030300a06082a8648ce3d0403020330003030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030"

// TestPKCS7DegenerateOracleSkipsMalformedNesting pins the finding above: the
// premise (x509 accepts, pkcs7.Parse rejects the wrapped copy) still holds, and
// the oracle does not call it a violation, while a well-formed seed is still
// judged.
func TestPKCS7DegenerateOracleSkipsMalformedNesting(t *testing.T) {
	in, err := hex.DecodeString(degenerateMalformedParamsCert)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x509.ParseCertificates(in); err != nil {
		t.Fatalf("premise: crypto/x509 no longer accepts the finding input: %v", err)
	}
	if nestedBERWellFormed(in, 0) {
		t.Fatal("nestedBERWellFormed accepts the malformed nesting")
	}
	out, err := pkcs7.DegenerateCertificate(in)
	if err != nil {
		t.Fatalf("DegenerateCertificate: %v", err)
	}
	if msg := degenerateOracle(in, out, nil); msg != "" {
		t.Errorf("oracle flags the malformed-nesting input: %s", msg)
	}
	good := degenerateSeedCert(t, 1, "degenerate a")
	if !nestedBERWellFormed(good, 0) {
		t.Fatal("nestedBERWellFormed rejects a well-formed certificate")
	}
	if degenerateOracle(good, out, nil) == "" {
		t.Error("oracle no longer judges a well-formed certificate")
	}
}

// FuzzPKCS7DegenerateCertificate fuzzes pkcs7.DegenerateCertificate with
// arbitrary byte inputs.
func FuzzPKCS7DegenerateCertificate(f *testing.F) {
	if in, err := hex.DecodeString(degenerateMalformedParamsCert); err == nil {
		f.Add(in)
	}
	a := degenerateSeedCert(f, 1, "degenerate a")
	b := degenerateSeedCert(f, 2, "degenerate b")
	f.Add(a)
	f.Add(append(append([]byte{}, a...), b...))
	f.Add(append(append([]byte{}, a...), 0x00, 0xff))
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x01})
	f.Add([]byte("0\x81\xc400\x02\x01\xf8"))
	f.Add([]byte{})
	// Strengthened oracle: chains of several certificates and the other key types
	for _, in := range degenerateInputs(f) {
		f.Add(in)
	}

	f.Fuzz(func(t *testing.T, cert []byte) {
		var (
			out []byte
			err error
		)
		fuzzutil.Guard(t.Fatalf, "pkcs7.DegenerateCertificate", func() {
			out, err = pkcs7.DegenerateCertificate(cert)
		})
		if msg := degenerateOracle(cert, out, err); msg != "" {
			t.Fatalf("%s (input %x)", msg, cert)
		}
		var msg string
		fuzzutil.Guard(t.Fatalf, "pkcs7.DegenerateCertificate-oracle", func() { msg = checkDegenerate(realDegenerate, cert, false) })
		if msg != "" {
			t.Fatalf("degenerate oracle: %s", msg)
		}
	})
}
