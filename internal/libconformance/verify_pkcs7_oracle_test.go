package libconformance

// Oracle for FuzzPKCS7Verify.
//
// # What it asserts (and why each relation is sound)
//
// For one parsed token and one content variant it runs every verify entry
// point and checks:
//
//  1. Entry-point agreement. Without a trust store, Verify(),
//     VerifyWithChainAtTime(nil, t) and VerifyWithOpts({CurrentTime: t}) run
//     the same code (verify.go: the time only feeds ee.Verify, which is skipped
//     when Roots is nil), so their errors must be textually identical.
//  2. Trust monotonicity. Accepting with a trust store implies accepting
//     without one: the store only adds the ee.Verify step.
//  3. Independent re-derivation of every acceptance (verifyAcceptedFacts):
//     the signer certificate is found by issuer and serial from the raw
//     bytes, the message-digest attribute equals a digest of the content that
//     this file computes with its own OID table, the signing time is inside the
//     certificate validity, and the signature checks with crypto/x509 using an
//     algorithm chosen from the certificate key type, not from the token's
//     signature OID (only the hash of an ECDSA signature follows its
//     ecdsa-with-SHAn OID, see oracleSignatureHash; the digestAlgorithm hashes
//     the content, not the signature). Signatures this file cannot model (ML-DSA) are not
//     re-checked; that is stated, not hidden.
//  4. Trust-store acceptance implies the signer chains to the harness root at
//     the verification time (crypto/x509).
//  5. For the exact seed bytes of a scenario, the verdict class equals the
//     scenario's (a seed built as valid that returns an error fails).
//
// What it does not check: the content-type attribute (the library does not
// check it either; see the report), signatures made with an algorithm the
// oracle cannot model, and rejection of arbitrary mutated tokens (the
// oracle is one-directional there).

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"hash"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"

	"github.com/keyorixhq/keyorix/internal/fuzzutil"
)

var (
	oidAttrMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidAttrSigningTime   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}
)

// oracleHash maps the digest OIDs the library accepts for its signature
// algorithms to a hash. It is written out here, not read from the library.
func oracleHash(oid asn1.ObjectIdentifier) (crypto.Hash, func() hash.Hash, bool) {
	switch oid.String() {
	case "1.3.14.3.2.26", "1.2.840.10045.4.1": // sha1, ecdsa-with-SHA1
		return crypto.SHA1, sha1.New, true
	case "2.16.840.1.101.3.4.2.1", "1.2.840.10045.4.3.2": // sha256, ecdsa-with-SHA256
		return crypto.SHA256, sha256.New, true
	case "2.16.840.1.101.3.4.2.2", "1.2.840.10045.4.3.3": // sha384, ecdsa-with-SHA384
		return crypto.SHA384, sha512.New384, true
	case "2.16.840.1.101.3.4.2.3", "1.2.840.10045.4.3.4": // sha512, ecdsa-with-SHA512
		return crypto.SHA512, sha512.New, true
	}
	return 0, nil, false
}

// verifyRun is the outcome of every entry point for one token and content.
type verifyRun struct {
	plain, atTime, opts     error // no trust store
	chain, chainAt, optsPKI error // with the harness root
}

func runVerifyEntryPoints(t *testing.T, data []byte, content []byte, setContent bool, roots *x509.CertPool) (*pkcs7.PKCS7, verifyRun) {
	t.Helper()
	p7, err := pkcs7.Parse(data)
	if err != nil {
		return nil, verifyRun{}
	}
	if setContent {
		p7.Content = content
	}
	var r verifyRun
	fuzzutil.Guard(t.Fatalf, "pkcs7.Verify entry points", func() {
		r.plain = p7.Verify()
		r.atTime = p7.VerifyWithChainAtTime(nil, verifyFuzzFixedTime)
		r.opts = p7.VerifyWithOpts(x509.VerifyOptions{CurrentTime: verifyFuzzFixedTime})
		r.chain = p7.VerifyWithChain(roots)
		r.chainAt = p7.VerifyWithChainAtTime(roots, verifyFuzzFixedTime)
		r.optsPKI = p7.VerifyWithOpts(x509.VerifyOptions{Roots: roots, CurrentTime: verifyFuzzFixedTime})
	})
	return p7, r
}

func errText(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}

// checkVerifyOracle applies relations 1-4 to one run.
func checkVerifyOracle(t *testing.T, p7 *pkcs7.PKCS7, r verifyRun, roots *x509.CertPool, data []byte) {
	t.Helper()
	if errText(r.plain) != errText(r.atTime) || errText(r.plain) != errText(r.opts) {
		t.Fatalf("entry points disagree without a trust store: Verify=%q AtTime(nil)=%q Opts=%q (input %x)",
			errText(r.plain), errText(r.atTime), errText(r.opts), data)
	}
	for name, err := range map[string]error{"VerifyWithChain": r.chain, "VerifyWithChainAtTime": r.chainAt, "VerifyWithOpts(roots)": r.optsPKI} {
		if err == nil && r.plain != nil {
			t.Fatalf("TRUST MONOTONICITY VIOLATION: %s accepted but Verify without a trust store rejected: %v (input %x)", name, r.plain, data)
		}
	}
	if r.plain == nil {
		if msg := verifyAcceptedFacts(p7); msg != "" {
			t.Fatalf("FAIL-CLOSED VIOLATION: Verify accepted but %s (input %x)", msg, data)
		}
	}
	if r.chainAt == nil || r.optsPKI == nil {
		if !verifyAllSignersChain(p7, roots, verifyFuzzFixedTime) {
			t.Fatalf("FAIL-CLOSED VIOLATION: trust-store verify accepted but crypto/x509 rejects a signer certificate against the same roots (input %x)", data)
		}
	}
}

// verifyAllSignersChain: every signer's certificate chains to roots at tm.
func verifyAllSignersChain(p7 *pkcs7.PKCS7, roots *x509.CertPool, tm time.Time) bool {
	inter := x509.NewCertPool()
	for _, c := range p7.Certificates {
		inter.AddCert(c)
	}
	for _, c := range signerCertsOf(p7) {
		if c == nil {
			return false
		}
		if _, err := c.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: tm, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
			return false
		}
	}
	return true
}

// verifyAcceptedFacts re-derives, per signer, the facts an acceptance rests
// on. It returns "" when they hold and a description of the first one that
// does not.
func verifyAcceptedFacts(p7 *pkcs7.PKCS7) string {
	if len(p7.Signers) == 0 {
		return "the message has no signers"
	}
	certs := signerCertsOf(p7)
	for i, s := range p7.Signers {
		cert := certs[i]
		if cert == nil {
			return fmt.Sprintf("signer %d has no certificate in the token", i)
		}
		signed := p7.Content
		h, newHash, hashKnown := oracleHash(s.DigestAlgorithm.Algorithm)
		if len(s.AuthenticatedAttributes) > 0 {
			var digest []byte
			digestFound := false
			var attrDER []byte
			for _, a := range s.AuthenticatedAttributes {
				enc, err := asn1.Marshal(struct {
					Type  asn1.ObjectIdentifier
					Value asn1.RawValue
				}{a.Type, a.Value})
				if err != nil {
					return fmt.Sprintf("signer %d: attribute re-encode failed: %v", i, err)
				}
				attrDER = append(attrDER, enc...)
				switch {
				case a.Type.Equal(oidAttrMessageDigest):
					if _, err := asn1.Unmarshal(a.Value.Bytes, &digest); err != nil {
						return fmt.Sprintf("signer %d: message-digest attribute is not an OCTET STRING: %v", i, err)
					}
					digestFound = true
				case a.Type.Equal(oidAttrSigningTime):
					var tm time.Time
					if _, err := asn1.Unmarshal(a.Value.Bytes, &tm); err == nil {
						if tm.After(cert.NotAfter) || tm.Before(cert.NotBefore) {
							return fmt.Sprintf("signer %d: signing time %s outside certificate validity", i, tm.Format(time.RFC3339))
						}
					}
				}
			}
			if !digestFound {
				return fmt.Sprintf("signer %d: no message-digest attribute", i)
			}
			if hashKnown {
				hh := newHash()
				hh.Write(p7.Content)
				if !bytes.Equal(hh.Sum(nil), digest) {
					return fmt.Sprintf("signer %d: message-digest attribute does not match the content", i)
				}
			}
			set, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: attrDER})
			if err != nil {
				return fmt.Sprintf("signer %d: attribute set re-encode failed: %v", i, err)
			}
			signed = set
		}
		pss := s.DigestEncryptionAlgorithm.Algorithm.Equal(pkcs7.OIDEncryptionAlgorithmRSAPSS)
		sigHash, sigHashKnown := oracleSignatureHash(cert, s.DigestEncryptionAlgorithm.Algorithm, h, hashKnown)
		if msg := oracleCheckSignature(cert, sigHash, sigHashKnown, pss, signed, s.EncryptedDigest); msg != "" {
			return fmt.Sprintf("signer %d: %s", i, msg)
		}
	}
	return ""
}

// oracleSignatureHash returns the hash the signature itself is computed with.
// The SignerInfo digestAlgorithm only hashes the content for the message-digest
// attribute; for an ECDSA key an ecdsa-with-SHAn signature OID names the hash of
// the signature (RFC 5753), so a token whose digestAlgorithm differs from it is
// still a valid signature over the same bytes. Every other signature OID (RSA,
// id-ecPublicKey, unknown) defers to the digestAlgorithm hash.
func oracleSignatureHash(cert *x509.Certificate, sigOID asn1.ObjectIdentifier, digestHash crypto.Hash, digestKnown bool) (crypto.Hash, bool) {
	if _, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok {
		return digestHash, digestKnown
	}
	switch sigOID.String() {
	case "1.2.840.10045.4.1": // ecdsa-with-SHA1
		return crypto.SHA1, true
	case "1.2.840.10045.4.3.2": // ecdsa-with-SHA256
		return crypto.SHA256, true
	case "1.2.840.10045.4.3.3": // ecdsa-with-SHA384
		return crypto.SHA384, true
	case "1.2.840.10045.4.3.4": // ecdsa-with-SHA512
		return crypto.SHA512, true
	}
	return digestHash, digestKnown
}

// oracleCheckSignature verifies sig over signed with an algorithm taken from
// the certificate's key type. ML-DSA (and unknown digests) are not modelled.
func oracleCheckSignature(cert *x509.Certificate, h crypto.Hash, hashKnown, pss bool, signed, sig []byte) string {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if !hashKnown {
			return ""
		}
		hh := h.New()
		hh.Write(signed)
		// The padding follows the signature OID: id-RSASSA-PSS selects PSS with
		// a salt as long as the hash (the only profile the library accepts),
		// every other RSA OID selects PKCS#1 v1.5.
		if pss {
			opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}
			if err := rsa.VerifyPSS(pub, h, hh.Sum(nil), sig, opts); err != nil {
				return "RSA-PSS signature does not verify"
			}
		} else if err := rsa.VerifyPKCS1v15(pub, h, hh.Sum(nil), sig); err != nil {
			return "RSA PKCS#1 v1.5 signature does not verify"
		}
	case *ecdsa.PublicKey:
		if !hashKnown {
			return ""
		}
		hh := h.New()
		hh.Write(signed)
		if !ecdsa.VerifyASN1(pub, hh.Sum(nil), sig) {
			return "ECDSA signature does not verify"
		}
	case ed25519.PublicKey:
		if !ed25519.Verify(pub, signed, sig) {
			return "Ed25519 signature does not verify"
		}
	}
	return ""
}
