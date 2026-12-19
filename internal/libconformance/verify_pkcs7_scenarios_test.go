package libconformance

// Deterministic seed scenarios for FuzzPKCS7Verify.
//
// # Why this file exists
//
// FuzzPKCS7Verify used to start from one valid token (ECDSA P-256, attached
// content, signed attributes, SHA-1). A mutation of the library that touches
// any other branch of the verification path (a different digest, a signer
// without signed attributes, a second signer, a detached payload, a signing
// time on the edge of the certificate validity window, ...) was never executed
// by the seeds, so no oracle could see it. This file builds one token per
// input property that decides a branch, from a test CA whose key material is
// derived from fixed labels.
//
// # Determinism
//
// The standard library ignores a caller supplied random reader (crypto/ecdsa,
// crypto/rsa and crypto/x509 use their own source unless GODEBUG
// cryptocustomrand=1 is set), so the keys and signatures here never go through
// one:
//   - RSA primes come from SHA-256 expansion of a label (no key generation);
//   - ECDSA signatures use a nonce derived from the key and the digest;
//   - Ed25519 and ML-DSA are deterministic (ML-DSA through SignDeterministic);
//   - every signing time is an explicit attribute, never time.Now().
//
// TestPKCS7VerifyScenarioSeedsDeterministic builds everything twice from
// scratch and compares the bytes; it logs the sha256 of every seed.
//
// # Oracle data
//
// Each scenario carries the verdict class Verify must return for it ("ok",
// "digest", "sig", ...), the content the parsed token must expose, and the
// certificates that signed it. Verdict "any" marks a seed that exists to
// execute a line whose verdict has no independent reference here; it is built
// and fed to the fuzzer, but its verdict is not asserted.

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"
)

// Verdict classes returned by classifyVerifyErr.
const (
	verdictOK       = "ok"
	verdictDigest   = "digest"   // *pkcs7.MessageDigestMismatchError
	verdictSig      = "sig"      // signature check failed (default class)
	verdictTime     = "time"     // signing time outside the certificate validity
	verdictNoCert   = "nocert"   // no certificate for the signer
	verdictNoSigner = "nosigner" // message has no signers
	verdictAttr     = "attr"     // a required signed attribute is missing
	verdictAlg      = "alg"      // unsupported or malformed algorithm
	verdictChain    = "chain"    // certificate chain verification failed
	verdictAny      = "any"      // scenario only: verdict not asserted
)

// classifyVerifyErr maps a Verify* error to a verdict class. The classes are
// derived from the error text of the pinned library version; the scenario
// test fails loudly if a class stops matching.
func classifyVerifyErr(err error) string {
	if err == nil {
		return verdictOK
	}
	if _, ok := errors.AsType[*pkcs7.MessageDigestMismatchError](err); ok {
		return verdictDigest
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "has no signers"):
		return verdictNoSigner
	case strings.Contains(msg, "No certificate for signer"):
		return verdictNoCert
	case strings.Contains(msg, "outside of certificate validity"):
		return verdictTime
	case strings.Contains(msg, "attribute type not in attributes"):
		return verdictAttr
	case strings.Contains(msg, "failed to verify certificate chain"):
		return verdictChain
	case errors.Is(err, pkcs7.ErrUnsupportedAlgorithm),
		strings.Contains(msg, "unsupported"),
		strings.Contains(msg, "not supported"),
		strings.Contains(msg, "must be absent"),
		strings.Contains(msg, "RSASSA-PSS"):
		return verdictAlg
	}
	return verdictSig
}

// --- deterministic key material ---------------------------------------------

// seedBytes expands a label into n bytes (SHA-256 in counter mode).
func seedBytes(label string, n int) []byte {
	out := make([]byte, 0, n+sha256.Size)
	for ctr := uint32(0); len(out) < n; ctr++ {
		h := sha256.New()
		h.Write([]byte("keyorix-libconf-pkcs7-seed/v1/"))
		h.Write([]byte(label))
		h.Write([]byte{byte(ctr >> 24), byte(ctr >> 16), byte(ctr >> 8), byte(ctr)})
		out = h.Sum(out)
	}
	return out[:n]
}

// seedSigner is a crypto.Signer whose signatures are deterministic. It does
// not implement crypto.MessageSigner, so pkcs7 hands it the digest.
type seedSigner struct {
	pub  crypto.PublicKey
	sign func(msg []byte, opts crypto.SignerOpts) ([]byte, error)
}

func (s *seedSigner) Public() crypto.PublicKey { return s.pub }

func (s *seedSigner) Sign(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.sign(msg, opts)
}

func seedPrime(label string, bits int) *big.Int {
	one := big.NewInt(1)
	e := big.NewInt(65537)
	for ctr := 0; ; ctr++ {
		b := seedBytes(fmt.Sprintf("%s/%d", label, ctr), bits/8)
		b[0] |= 0xc0
		b[len(b)-1] |= 1
		p := new(big.Int).SetBytes(b)
		if new(big.Int).GCD(nil, nil, e, new(big.Int).Sub(p, one)).Cmp(one) != 0 {
			continue
		}
		if p.ProbablyPrime(20) {
			return p
		}
	}
}

func seedRSASigner(tb testing.TB, label string) *seedSigner {
	tb.Helper()
	one := big.NewInt(1)
	p := seedPrime(label+"/p", 1024)
	q := seedPrime(label+"/q", 1024)
	if p.Cmp(q) == 0 {
		tb.Fatalf("seedRSASigner: identical primes for %q", label)
	}
	pm1 := new(big.Int).Sub(p, one)
	qm1 := new(big.Int).Sub(q, one)
	lcm := new(big.Int).Div(new(big.Int).Mul(pm1, qm1), new(big.Int).GCD(nil, nil, pm1, qm1))
	d := new(big.Int).ModInverse(big.NewInt(65537), lcm)
	key := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: new(big.Int).Mul(p, q), E: 65537},
		D:         d,
		Primes:    []*big.Int{p, q},
	}
	key.Precompute()
	if err := key.Validate(); err != nil {
		tb.Fatalf("seedRSASigner: invalid key for %q: %v", label, err)
	}
	return &seedSigner{pub: &key.PublicKey, sign: func(digest []byte, opts crypto.SignerOpts) ([]byte, error) {
		return rsa.SignPKCS1v15(nil, key, opts.HashFunc(), digest)
	}}
}

func seedECDSASigner(tb testing.TB, label string, curve elliptic.Curve) *seedSigner {
	tb.Helper()
	n := curve.Params().N
	byteLen := (n.BitLen() + 7) / 8
	scalar := make([]byte, byteLen)
	copy(scalar[byteLen-min(byteLen, 64):], seedBytes(label+"/scalar", min(byteLen, 64)))
	key, err := ecdsa.ParseRawPrivateKey(curve, scalar)
	if err != nil {
		tb.Fatalf("seedECDSASigner: %q: %v", label, err)
	}
	d := new(big.Int).SetBytes(scalar) // the private scalar, as validated by ParseRawPrivateKey
	var ec ecdh.Curve
	switch curve {
	case elliptic.P256():
		ec = ecdh.P256()
	case elliptic.P384():
		ec = ecdh.P384()
	case elliptic.P521():
		ec = ecdh.P521()
	default:
		tb.Fatalf("seedECDSASigner: unsupported curve %s", curve.Params().Name)
	}
	return &seedSigner{pub: &key.PublicKey, sign: func(digest []byte, _ crypto.SignerOpts) ([]byte, error) {
		z := new(big.Int).SetBytes(digest)
		if excess := len(digest)*8 - n.BitLen(); excess > 0 {
			z.Rsh(z, uint(excess))
		}
		nMinus1 := new(big.Int).Sub(n, big.NewInt(1))
		for ctr := 0; ; ctr++ {
			// Nonce from the private scalar and the digest; both are fixed
			// test inputs, so the signature is reproducible.
			kb := seedBytes(fmt.Sprintf("%s/nonce/%x/%d", label, digest, ctr), byteLen+8)
			k := new(big.Int).SetBytes(kb)
			k.Mod(k, nMinus1).Add(k, big.NewInt(1))
			ek, err := ec.NewPrivateKey(k.FillBytes(make([]byte, byteLen)))
			if err != nil {
				return nil, err
			}
			pt := ek.PublicKey().Bytes() // 0x04 || X || Y
			r := new(big.Int).SetBytes(pt[1 : 1+byteLen])
			r.Mod(r, n)
			if r.Sign() == 0 {
				continue
			}
			s := new(big.Int).Mul(r, d)
			s.Add(s, z)
			s.Mul(s, new(big.Int).ModInverse(k, n))
			s.Mod(s, n)
			if s.Sign() == 0 {
				continue
			}
			return asn1.Marshal(struct{ R, S *big.Int }{r, s})
		}
	}}
}

func seedEd25519Signer(label string) *seedSigner {
	key := ed25519.NewKeyFromSeed(seedBytes(label+"/seed", ed25519.SeedSize))
	return &seedSigner{pub: key.Public(), sign: func(msg []byte, _ crypto.SignerOpts) ([]byte, error) {
		return ed25519.Sign(key, msg), nil
	}}
}

func seedMLDSASigner(tb testing.TB, label string) *seedSigner {
	tb.Helper()
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seedBytes(label+"/seed", mldsa.PrivateKeySize))
	if err != nil {
		tb.Fatalf("seedMLDSASigner: %q: %v", label, err)
	}
	return &seedSigner{pub: key.Public(), sign: func(msg []byte, opts crypto.SignerOpts) ([]byte, error) {
		return key.SignDeterministic(msg, opts)
	}}
}

// --- deterministic test CA ----------------------------------------------------

// seedLeaf is a signing identity: certificate plus its deterministic signer.
type seedLeaf struct {
	cert *x509.Certificate
	key  *seedSigner
}

// pkcs7SeedPKI is the test CA shared by all scenarios. Validity of the CA
// certificates and of the ordinary leaves is 2000-2100, matching
// buildVerifyFuzzPKI, so verifyFuzzFixedTime is inside it.
type pkcs7SeedPKI struct {
	root, inter, otherRoot *x509.Certificate
	roots                  *x509.CertPool

	rsa, p256, p384, p521, ed25519, mldsa *seedLeaf
	underInter                            *seedLeaf // P-256 leaf issued by inter
	short                                 *seedLeaf // P-256 leaf valid 2020-2030 only
	secondP256                            *seedLeaf // second signer for two-signer tokens

	// Lookup distractors for the P-256 leaf (serial 4, issuer root): one with
	// the same serial and another issuer, one with the same issuer and another
	// serial.
	dupSerial, sameIssuer *x509.Certificate
}

var (
	pkcs7SeedNotBefore = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	pkcs7SeedNotAfter  = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
	shortLeafNotBefore = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	shortLeafNotAfter  = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	// pkcs7SeedSigningTime is the explicit signing-time attribute of every
	// scenario that does not set its own.
	pkcs7SeedSigningTime = time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
)

func seedIssue(tb testing.TB, serial int64, cn string, isCA bool, nb, na time.Time, subject crypto.PublicKey, issuer *x509.Certificate, issuerKey *seedSigner) *x509.Certificate {
	tb.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             nb,
		NotAfter:              na,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	parent := issuer
	if parent == nil {
		parent = tmpl // self-signed
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, subject, issuerKey)
	if err != nil {
		tb.Fatalf("seedIssue %q: %v", cn, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		tb.Fatalf("seedIssue %q: parse: %v", cn, err)
	}
	return cert
}

func newPKCS7SeedPKI(tb testing.TB) *pkcs7SeedPKI {
	tb.Helper()
	nb, na := pkcs7SeedNotBefore, pkcs7SeedNotAfter
	rootKey := seedECDSASigner(tb, "root", elliptic.P256())
	interKey := seedECDSASigner(tb, "inter", elliptic.P256())
	otherKey := seedECDSASigner(tb, "other-root", elliptic.P256())

	p := &pkcs7SeedPKI{}
	p.root = seedIssue(tb, 1, "Seed Root", true, nb, na, rootKey.pub, nil, rootKey)
	p.inter = seedIssue(tb, 2, "Seed Intermediate", true, nb, na, interKey.pub, p.root, rootKey)
	p.otherRoot = seedIssue(tb, 50, "Seed Other Root", true, nb, na, otherKey.pub, nil, otherKey)
	p.roots = x509.NewCertPool()
	p.roots.AddCert(p.root)

	leaf := func(serial int64, cn string, key *seedSigner) *seedLeaf {
		return &seedLeaf{cert: seedIssue(tb, serial, cn, false, nb, na, key.pub, p.root, rootKey), key: key}
	}
	p.rsa = leaf(3, "Seed RSA Leaf", seedRSASigner(tb, "leaf-rsa"))
	p.p256 = leaf(4, "Seed P256 Leaf", seedECDSASigner(tb, "leaf-p256", elliptic.P256()))
	p.p384 = leaf(5, "Seed P384 Leaf", seedECDSASigner(tb, "leaf-p384", elliptic.P384()))
	p.p521 = leaf(6, "Seed P521 Leaf", seedECDSASigner(tb, "leaf-p521", elliptic.P521()))
	p.ed25519 = leaf(7, "Seed Ed25519 Leaf", seedEd25519Signer("leaf-ed25519"))
	p.mldsa = leaf(8, "Seed MLDSA44 Leaf", seedMLDSASigner(tb, "leaf-mldsa44"))
	p.secondP256 = leaf(11, "Seed Second P256 Leaf", seedECDSASigner(tb, "leaf-p256-second", elliptic.P256()))

	shortKey := seedECDSASigner(tb, "leaf-short", elliptic.P256())
	p.short = &seedLeaf{cert: seedIssue(tb, 9, "Seed Short Leaf", false, shortLeafNotBefore, shortLeafNotAfter, shortKey.pub, p.root, rootKey), key: shortKey}
	underKey := seedECDSASigner(tb, "leaf-under-inter", elliptic.P256())
	p.underInter = &seedLeaf{cert: seedIssue(tb, 10, "Seed Leaf Under Intermediate", false, nb, na, underKey.pub, p.inter, interKey), key: underKey}

	distractorKey := seedECDSASigner(tb, "distractor", elliptic.P256())
	p.dupSerial = seedIssue(tb, 4, "Seed Dup Serial", false, nb, na, distractorKey.pub, p.otherRoot, otherKey)
	p.sameIssuer = seedIssue(tb, 99, "Seed Same Issuer", false, nb, na, distractorKey.pub, p.root, rootKey)
	return p
}

var (
	cachedSeedPKI     *pkcs7SeedPKI
	cachedSeedPKIOnce sync.Once
)

// cachedPKCS7SeedPKI builds the CA once per process (RSA prime search is the
// expensive part).
func cachedPKCS7SeedPKI(tb testing.TB) *pkcs7SeedPKI {
	tb.Helper()
	cachedSeedPKIOnce.Do(func() { cachedSeedPKI = newPKCS7SeedPKI(tb) })
	return cachedSeedPKI
}

// --- token builder --------------------------------------------------------------

type seedSignerCfg struct {
	leaf            *seedLeaf
	digest          asn1.ObjectIdentifier // default SHA-256
	parents         []*x509.Certificate
	noAttr          bool // SignWithoutAttr
	skipCerts       bool
	skipSigningTime bool
	signingTime     *time.Time // default pkcs7SeedSigningTime
	extraAttrs      []pkcs7.Attribute
}

type seedSpec struct {
	content     []byte
	contentType asn1.ObjectIdentifier
	signers     []seedSignerCfg
	preCerts    []*x509.Certificate // added before the signers' own certificates
	detach      bool
	noSupply    bool   // detached token whose payload the verifier does not get
	exposes     []byte // content the parsed token exposes when post replaces it
	post        func(sd *pkcs7.SignedData)
}

func buildSeedToken(tb testing.TB, spec seedSpec) []byte {
	tb.Helper()
	sd, err := pkcs7.NewSignedData(spec.content)
	if err != nil {
		tb.Fatalf("NewSignedData: %v", err)
	}
	if spec.contentType != nil {
		sd.SetContentType(spec.contentType)
	}
	for _, c := range spec.preCerts {
		sd.AddCertificate(c)
	}
	for i, s := range spec.signers {
		digest := s.digest
		if digest == nil {
			digest = pkcs7.OIDDigestAlgorithmSHA256
		}
		sd.SetDigestAlgorithm(digest)
		cfg := pkcs7.SignerInfoConfig{SkipCertificates: s.skipCerts, SkipSigningTime: s.skipSigningTime}
		if !s.skipSigningTime {
			st := pkcs7SeedSigningTime
			if s.signingTime != nil {
				st = *s.signingTime
			}
			cfg.ExtraSignedAttributes = append(cfg.ExtraSignedAttributes, pkcs7.Attribute{Type: pkcs7.OIDAttributeSigningTime, Value: st})
		}
		cfg.ExtraSignedAttributes = append(cfg.ExtraSignedAttributes, s.extraAttrs...)
		if s.noAttr {
			err = sd.SignWithoutAttr(s.leaf.cert, s.leaf.key, cfg)
		} else {
			err = sd.AddSignerChain(s.leaf.cert, s.leaf.key, s.parents, cfg)
		}
		if err != nil {
			tb.Fatalf("signer %d: %v", i, err)
		}
	}
	if spec.post != nil {
		spec.post(sd)
	}
	if spec.detach {
		sd.Detach()
	}
	der, err := sd.Finish()
	if err != nil {
		tb.Fatalf("Finish: %v", err)
	}
	return der
}

// pkcs7VerifyScenario is one seed token plus what an independent reader
// knows about it.
type pkcs7VerifyScenario struct {
	name    string
	der     []byte
	content []byte // payload the token signs (attached: also p7.Content)
	supply  bool   // detached: the verifier supplies content before verifying
	verify  string // expected verdict class of Verify(), or verdictAny
	signers []*x509.Certificate
}

var (
	seedContent         = []byte("keyorix libconformance pkcs7 verify seed content")
	seedOtherContent    = []byte("keyorix libconformance pkcs7 tampered content")
	seedDetachedPayload = []byte("keyorix libconformance pkcs7 detached payload")
)

// seedDetachedPayloads are the payloads FuzzPKCS7Verify tries on a token whose
// content is empty (a detached signature carries no content, and a fuzz input
// cannot also carry the payload).
func seedDetachedPayloads() [][]byte { return [][]byte{seedDetachedPayload, {}} }

func buildPKCS7VerifyScenarios(tb testing.TB, pki *pkcs7SeedPKI) []pkcs7VerifyScenario {
	tb.Helper()
	var out []pkcs7VerifyScenario
	add := func(name, verify string, spec seedSpec) {
		if spec.content == nil {
			spec.content = seedContent
		}
		sc := pkcs7VerifyScenario{
			name:    name,
			der:     buildSeedToken(tb, spec),
			content: spec.content,
			supply:  spec.detach && !spec.noSupply,
			verify:  verify,
		}
		if spec.detach {
			sc.content = nil
			if sc.supply {
				sc.content = spec.content
			}
		}
		if spec.exposes != nil {
			sc.content = spec.exposes
		}
		for _, s := range spec.signers {
			sc.signers = append(sc.signers, s.leaf.cert)
		}
		out = append(out, sc)
	}
	one := func(l *seedLeaf, digest asn1.ObjectIdentifier) []seedSignerCfg {
		return []seedSignerCfg{{leaf: l, digest: digest}}
	}
	noAttr := func(l *seedLeaf, digest asn1.ObjectIdentifier) []seedSignerCfg {
		return []seedSignerCfg{{leaf: l, digest: digest, noAttr: true}}
	}
	sha1, sha256o, sha384, sha512o := pkcs7.OIDDigestAlgorithmSHA1, pkcs7.OIDDigestAlgorithmSHA256, pkcs7.OIDDigestAlgorithmSHA384, pkcs7.OIDDigestAlgorithmSHA512

	// Valid tokens, one per signature scheme and digest.
	add("rsa-sha256-attrs", verdictOK, seedSpec{signers: one(pki.rsa, sha256o)})
	add("rsa-sha1-attrs", verdictOK, seedSpec{signers: one(pki.rsa, sha1)})
	add("rsa-sha384-attrs", verdictOK, seedSpec{signers: one(pki.rsa, sha384)})
	add("rsa-sha512-attrs", verdictOK, seedSpec{signers: one(pki.rsa, sha512o)})
	add("ecdsa-p256-sha256-attrs", verdictOK, seedSpec{signers: one(pki.p256, sha256o)})
	add("ecdsa-p256-sha1-attrs", verdictOK, seedSpec{signers: one(pki.p256, sha1)})
	add("ecdsa-p256-sha512-attrs", verdictOK, seedSpec{signers: one(pki.p256, sha512o)})
	add("ecdsa-p384-sha384-attrs", verdictOK, seedSpec{signers: one(pki.p384, sha384)})
	add("ecdsa-p521-sha512-attrs", verdictOK, seedSpec{signers: one(pki.p521, sha512o)})
	add("ed25519-sha512-attrs", verdictOK, seedSpec{signers: one(pki.ed25519, sha512o)})
	add("mldsa44-attrs", verdictOK, seedSpec{signers: one(pki.mldsa, sha512o)})
	add("empty-content-attrs", verdictOK, seedSpec{content: []byte{}, signers: one(pki.p256, sha256o)})

	// Signed attributes absent: the signature covers the content itself.
	add("rsa-sha256-noattr", verdictOK, seedSpec{signers: noAttr(pki.rsa, sha256o)})
	add("ecdsa-p256-sha256-noattr", verdictOK, seedSpec{signers: noAttr(pki.p256, sha256o)})
	add("ecdsa-p384-sha384-noattr", verdictOK, seedSpec{signers: noAttr(pki.p384, sha384)})
	add("ed25519-noattr", verdictOK, seedSpec{signers: noAttr(pki.ed25519, sha512o)})

	// Detached content: the payload is supplied by the verifier, or missing.
	add("rsa-sha256-attrs-detached", verdictOK, seedSpec{content: seedDetachedPayload, detach: true, signers: one(pki.rsa, sha256o)})
	add("ecdsa-p256-noattr-detached", verdictOK, seedSpec{content: seedDetachedPayload, detach: true, signers: noAttr(pki.p256, sha256o)})
	add("ecdsa-p256-attrs-detached-no-payload", verdictDigest, seedSpec{content: seedDetachedPayload, detach: true, noSupply: true, signers: one(pki.p256, sha256o)})

	// Several signers, with an intermediate in the chain, and certificate lookup.
	add("two-signers-rsa-ecdsa", verdictOK, seedSpec{signers: []seedSignerCfg{
		{leaf: pki.rsa, digest: sha256o},
		{leaf: pki.p256, digest: sha384, noAttr: true},
	}})
	add("two-signers-first-tampered", verdictSig, seedSpec{
		signers: []seedSignerCfg{{leaf: pki.rsa, digest: sha256o}, {leaf: pki.p256, digest: sha256o}},
		post:    func(sd *pkcs7.SignedData) { sd.GetSignedData().SignerInfos[0].EncryptedDigest[8] ^= 0x01 },
	})
	add("two-signers-second-tampered", verdictSig, seedSpec{
		signers: []seedSignerCfg{{leaf: pki.rsa, digest: sha256o}, {leaf: pki.p256, digest: sha256o}},
		post:    func(sd *pkcs7.SignedData) { sd.GetSignedData().SignerInfos[1].EncryptedDigest[8] ^= 0x01 },
	})
	add("two-signers-second-no-certificate", verdictNoCert, seedSpec{signers: []seedSignerCfg{
		{leaf: pki.rsa, digest: sha256o},
		{leaf: pki.secondP256, digest: sha256o, skipCerts: true},
	}})
	add("two-signers-p256-twice", verdictOK, seedSpec{signers: []seedSignerCfg{
		{leaf: pki.p256, digest: sha256o},
		{leaf: pki.secondP256, digest: sha256o},
	}})
	add("chain-intermediate-in-token", verdictOK, seedSpec{signers: []seedSignerCfg{{leaf: pki.underInter, digest: sha256o, parents: []*x509.Certificate{pki.inter, pki.root}}}})
	add("chain-intermediate-only", verdictOK, seedSpec{signers: []seedSignerCfg{{leaf: pki.underInter, digest: sha256o, parents: []*x509.Certificate{pki.inter}}}})
	add("chain-intermediate-listed-first", verdictOK, seedSpec{preCerts: []*x509.Certificate{pki.inter}, signers: one(pki.underInter, sha256o)})
	add("cert-lookup-distractors-first", verdictOK, seedSpec{preCerts: []*x509.Certificate{pki.dupSerial, pki.sameIssuer}, signers: one(pki.p256, sha256o)})
	add("cert-lookup-only-distractors", verdictNoCert, seedSpec{preCerts: []*x509.Certificate{pki.dupSerial, pki.sameIssuer}, signers: []seedSignerCfg{{leaf: pki.p256, digest: sha256o, skipCerts: true}}})
	add("no-certificates", verdictNoCert, seedSpec{signers: []seedSignerCfg{{leaf: pki.p256, digest: sha256o, skipCerts: true}}})

	// Degenerate token: certificates only, no signers.
	degenerate, err := pkcs7.DegenerateCertificate(pki.p256.cert.Raw)
	if err != nil {
		tb.Fatalf("DegenerateCertificate: %v", err)
	}
	out = append(out, pkcs7VerifyScenario{name: "no-signers-degenerate", der: degenerate, verify: verdictNoSigner})

	// Tampering after signing.
	add("rsa-attrs-tampered-signature", verdictSig, seedSpec{signers: one(pki.rsa, sha256o), post: func(sd *pkcs7.SignedData) { sd.GetSignedData().SignerInfos[0].EncryptedDigest[8] ^= 0x01 }})
	add("ecdsa-attrs-tampered-signature", verdictSig, seedSpec{signers: one(pki.p256, sha256o), post: func(sd *pkcs7.SignedData) { sd.GetSignedData().SignerInfos[0].EncryptedDigest[8] ^= 0x01 }})
	add("ecdsa-noattr-tampered-signature", verdictSig, seedSpec{signers: noAttr(pki.p256, sha256o), post: func(sd *pkcs7.SignedData) { sd.GetSignedData().SignerInfos[0].EncryptedDigest[8] ^= 0x01 }})
	add("ed25519-attrs-tampered-signature", verdictSig, seedSpec{signers: one(pki.ed25519, sha512o), post: func(sd *pkcs7.SignedData) { sd.GetSignedData().SignerInfos[0].EncryptedDigest[8] ^= 0x01 }})
	add("mldsa44-attrs-tampered-signature", verdictSig, seedSpec{signers: one(pki.mldsa, sha512o), post: func(sd *pkcs7.SignedData) { sd.GetSignedData().SignerInfos[0].EncryptedDigest[8] ^= 0x01 }})
	replaceContent := func(sd *pkcs7.SignedData) {
		enc, err := asn1.Marshal(seedOtherContent)
		if err != nil {
			tb.Fatalf("marshal replacement content: %v", err)
		}
		sd.GetSignedData().ContentInfo.Content.Bytes = enc
	}
	add("ecdsa-attrs-content-replaced", verdictDigest, seedSpec{signers: one(pki.p256, sha256o), post: replaceContent, exposes: seedOtherContent})
	add("rsa-attrs-content-replaced", verdictDigest, seedSpec{signers: one(pki.rsa, sha256o), post: replaceContent, exposes: seedOtherContent})
	add("ecdsa-noattr-content-replaced", verdictSig, seedSpec{signers: noAttr(pki.p256, sha256o), post: replaceContent, exposes: seedOtherContent})
	add("digest-algorithm-swapped", verdictDigest, seedSpec{signers: one(pki.p256, sha1), post: func(sd *pkcs7.SignedData) {
		sd.GetSignedData().SignerInfos[0].DigestAlgorithm.Algorithm = pkcs7.OIDDigestAlgorithmSHA256
	}})
	add("message-digest-attribute-missing", verdictAttr, seedSpec{signers: one(pki.p256, sha256o), post: func(sd *pkcs7.SignedData) {
		si := &sd.GetSignedData().SignerInfos[0]
		for i := range si.AuthenticatedAttributes {
			if si.AuthenticatedAttributes[i].Type.Equal(pkcs7.OIDAttributeMessageDigest) {
				si.AuthenticatedAttributes = append(si.AuthenticatedAttributes[:i:i], si.AuthenticatedAttributes[i+1:]...)
				break
			}
		}
	}})
	add("message-digest-attribute-malformed", verdictAny, seedSpec{signers: one(pki.p256, sha256o), post: func(sd *pkcs7.SignedData) {
		si := &sd.GetSignedData().SignerInfos[0]
		for i := range si.AuthenticatedAttributes {
			if si.AuthenticatedAttributes[i].Type.Equal(pkcs7.OIDAttributeMessageDigest) {
				si.AuthenticatedAttributes[i].Value.Bytes = []byte{0x02, 0x01, 0x07} // INTEGER, not OCTET STRING
				si.AuthenticatedAttributes[i].Value.FullBytes = nil
			}
		}
	}})

	// Content-type attribute differs from the encapsulated content type, with a
	// valid signature over the attributes. No independent reference for the
	// verdict here (see the report), so it is built and executed, not asserted.
	add("content-type-attribute-mismatch", verdictAny, seedSpec{
		contentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4},
		signers:     one(pki.p256, sha256o),
		post:        func(sd *pkcs7.SignedData) { sd.GetSignedData().ContentInfo.ContentType = pkcs7.OIDData },
	})

	// Signing time against the certificate validity window (short leaf:
	// 2020-01-01T00:00:00Z .. 2030-01-01T00:00:00Z), on and around both edges.
	at := func(t time.Time) []seedSignerCfg {
		return []seedSignerCfg{{leaf: pki.short, digest: sha256o, signingTime: &t}}
	}
	add("signing-time-at-not-after", verdictOK, seedSpec{signers: at(shortLeafNotAfter)})
	add("signing-time-after-not-after", verdictTime, seedSpec{signers: at(shortLeafNotAfter.Add(time.Second))})
	add("signing-time-at-not-before", verdictOK, seedSpec{signers: at(shortLeafNotBefore)})
	add("signing-time-before-not-before", verdictTime, seedSpec{signers: at(shortLeafNotBefore.Add(-time.Second))})
	add("signing-time-absent", verdictOK, seedSpec{signers: []seedSignerCfg{{leaf: pki.p256, digest: sha256o, skipSigningTime: true}}})
	add("signing-time-undecodable", verdictAny, seedSpec{signers: []seedSignerCfg{{leaf: pki.short, digest: sha256o, skipSigningTime: true,
		extraAttrs: []pkcs7.Attribute{{Type: pkcs7.OIDAttributeSigningTime, Value: "not-a-time"}}}}})

	// Algorithm identifiers rewritten after signing.
	setSigAlg := func(alg asn1.ObjectIdentifier, params asn1.RawValue) func(sd *pkcs7.SignedData) {
		return func(sd *pkcs7.SignedData) {
			sd.GetSignedData().SignerInfos[0].DigestEncryptionAlgorithm = pkix.AlgorithmIdentifier{Algorithm: alg, Parameters: params}
		}
	}
	null := asn1.RawValue{FullBytes: []byte{0x05, 0x00}}
	add("rsa-signature-oid-rsaencryption", verdictOK, seedSpec{signers: one(pki.rsa, sha256o), post: setSigAlg(pkcs7.OIDEncryptionAlgorithmRSA, null)})
	add("ecdsa-signature-oid-legacy-ecpublickey", verdictOK, seedSpec{signers: one(pki.p256, sha256o), post: setSigAlg(pkcs7.OIDPublicKeyAlgorithmEC, asn1.RawValue{})})
	add("ecdsa-signature-oid-legacy-ecpublickey-null", verdictOK, seedSpec{signers: one(pki.p256, sha256o), post: setSigAlg(pkcs7.OIDPublicKeyAlgorithmEC, null)})
	add("ecdsa-signature-oid-legacy-ecpublickey-params", verdictAlg, seedSpec{signers: one(pki.p256, sha256o), post: setSigAlg(pkcs7.OIDPublicKeyAlgorithmEC, asn1.RawValue{FullBytes: []byte{0x04, 0x01, 0x00}})})
	add("ecdsa-signature-oid-legacy-ecpublickey-bad-digest", verdictAlg, seedSpec{signers: one(pki.p256, pkcs7.OIDDigestAlgorithmSHA256), post: func(sd *pkcs7.SignedData) {
		si := &sd.GetSignedData().SignerInfos[0]
		si.DigestEncryptionAlgorithm = pkix.AlgorithmIdentifier{Algorithm: pkcs7.OIDPublicKeyAlgorithmEC}
		si.DigestAlgorithm.Algorithm = pkcs7.OIDDigestAlgorithmECDSASHA256 // hash is known, signature digest is not
	}})
	add("ecdsa-signature-oid-curve-p256", verdictOK, seedSpec{signers: one(pki.p256, sha256o), post: setSigAlg(pkcs7.OIDEncryptionAlgorithmECDSAP256, asn1.RawValue{})})
	add("ecdsa-signature-oid-curve-p256-bad-digest", verdictAlg, seedSpec{signers: one(pki.p256, sha256o), post: func(sd *pkcs7.SignedData) {
		si := &sd.GetSignedData().SignerInfos[0]
		si.DigestEncryptionAlgorithm = pkix.AlgorithmIdentifier{Algorithm: pkcs7.OIDEncryptionAlgorithmECDSAP256}
		si.DigestAlgorithm.Algorithm = pkcs7.OIDDigestAlgorithmECDSASHA256
	}})
	add("signature-oid-unknown", verdictAlg, seedSpec{signers: one(pki.p256, sha256o), post: setSigAlg(asn1.ObjectIdentifier{1, 2, 3, 4}, asn1.RawValue{})})
	add("signature-oid-dsa", verdictAlg, seedSpec{signers: one(pki.p256, sha256o), post: setSigAlg(pkcs7.OIDDigestAlgorithmDSA, asn1.RawValue{})})
	add("signature-oid-ed25519-on-ecdsa-key", verdictSig, seedSpec{signers: one(pki.p256, sha256o), post: setSigAlg(pkcs7.OIDEncryptionAlgorithmEDDSA25519, asn1.RawValue{})})
	add("mldsa44-signature-parameters-present", verdictAlg, seedSpec{signers: one(pki.mldsa, sha512o), post: func(sd *pkcs7.SignedData) {
		sd.GetSignedData().SignerInfos[0].DigestEncryptionAlgorithm.Parameters = null
	}})
	add("digest-oid-unsupported", verdictAlg, seedSpec{signers: one(pki.p256, sha256o), post: func(sd *pkcs7.SignedData) {
		sd.GetSignedData().SignerInfos[0].DigestAlgorithm.Algorithm = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 5} // md5
	}})
	add("rsa-digest-oid-ecdsa-alias", verdictAlg, seedSpec{signers: one(pki.rsa, sha256o), post: func(sd *pkcs7.SignedData) {
		sd.GetSignedData().SignerInfos[0].DigestAlgorithm.Algorithm = pkcs7.OIDDigestAlgorithmECDSASHA256
	}})
	add("ecdsa-digest-oid-ecdsa-alias", verdictOK, seedSpec{signers: one(pki.p256, sha256o), post: func(sd *pkcs7.SignedData) {
		sd.GetSignedData().SignerInfos[0].DigestAlgorithm.Algorithm = pkcs7.OIDDigestAlgorithmECDSASHA256
	}})

	// RSASSA-PSS parameter profile. The signature itself stays PKCS#1 v1.5
	// (a PSS signature needs a random salt and would make the seed
	// non-deterministic), so a profile the library accepts ends at the
	// signature check (verdictSig) and every profile it refuses ends earlier
	// (verdictAlg). That reaches each parameter check of
	// getRSAPSSSignatureAlgorithm with a known verdict.
	type pssSpec struct {
		hash, mgf, mgfHash asn1.ObjectIdentifier
		salt, trailer      int
	}
	pssParams := func(s pssSpec, mgfRaw []byte) asn1.RawValue {
		type pssParameters struct {
			Hash         pkix.AlgorithmIdentifier `asn1:"explicit,tag:0,optional"`
			MGF          pkix.AlgorithmIdentifier `asn1:"explicit,tag:1,optional"`
			SaltLength   int                      `asn1:"explicit,tag:2,optional,default:20"`
			TrailerField int                      `asn1:"explicit,tag:3,optional,default:1"`
		}
		var p pssParameters
		p.Hash.Algorithm = s.hash
		if s.mgf != nil {
			p.MGF.Algorithm = s.mgf
			mh, err := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: s.mgfHash})
			if err != nil {
				tb.Fatalf("pssParams: %v", err)
			}
			p.MGF.Parameters = asn1.RawValue{FullBytes: mh}
			if mgfRaw != nil {
				p.MGF.Parameters = asn1.RawValue{FullBytes: mgfRaw}
			}
		}
		p.SaltLength, p.TrailerField = s.salt, s.trailer
		der, err := asn1.Marshal(p)
		if err != nil {
			tb.Fatalf("pssParams: %v", err)
		}
		return asn1.RawValue{FullBytes: der}
	}
	sha256Alg, sha384Alg, sha512Alg := pkcs7.OIDDigestAlgorithmSHA256, pkcs7.OIDDigestAlgorithmSHA384, pkcs7.OIDDigestAlgorithmSHA512
	mgf1 := pkcs7.OIDMaskGenerationFunctionMGF1
	addPSS := func(name, verdict string, digest asn1.ObjectIdentifier, s pssSpec) {
		add(name, verdict, seedSpec{signers: one(pki.rsa, digest), post: setSigAlg(pkcs7.OIDEncryptionAlgorithmRSAPSS, pssParams(s, nil))})
	}
	addPSS("rsa-pss-sha256-profile", verdictSig, sha256o, pssSpec{sha256Alg, mgf1, sha256Alg, 32, 1})
	addPSS("rsa-pss-sha384-profile", verdictSig, sha384, pssSpec{sha384Alg, mgf1, sha384Alg, 48, 1})
	addPSS("rsa-pss-sha512-profile", verdictSig, sha512o, pssSpec{sha512Alg, mgf1, sha512Alg, 64, 1})
	addPSS("rsa-pss-hash-sha1", verdictAlg, sha1, pssSpec{pkcs7.OIDDigestAlgorithmSHA1, mgf1, pkcs7.OIDDigestAlgorithmSHA1, 20, 1})
	addPSS("rsa-pss-hash-absent", verdictAlg, sha256o, pssSpec{nil, mgf1, sha256Alg, 32, 1})
	addPSS("rsa-pss-mgf-not-mgf1", verdictAlg, sha256o, pssSpec{sha256Alg, pkcs7.OIDEncryptionAlgorithmRSA, sha256Alg, 32, 1})
	addPSS("rsa-pss-mgf-hash-differs", verdictAlg, sha256o, pssSpec{sha256Alg, mgf1, sha384Alg, 32, 1})
	addPSS("rsa-pss-salt-default-20", verdictAlg, sha256o, pssSpec{sha256Alg, mgf1, sha256Alg, 20, 1})
	addPSS("rsa-pss-salt-too-long", verdictAlg, sha256o, pssSpec{sha256Alg, mgf1, sha256Alg, 33, 1})
	addPSS("rsa-pss-trailer-2", verdictAlg, sha256o, pssSpec{sha256Alg, mgf1, sha256Alg, 32, 2})
	addPSS("rsa-pss-signer-digest-differs", verdictAlg, sha384, pssSpec{sha256Alg, mgf1, sha256Alg, 32, 1})
	// MGF1 parameters that are a bare NULL instead of an AlgorithmIdentifier.
	add("rsa-pss-mgf-parameters-malformed", verdictAlg, seedSpec{signers: one(pki.rsa, sha256o),
		post: setSigAlg(pkcs7.OIDEncryptionAlgorithmRSAPSS, pssParams(pssSpec{sha256Alg, mgf1, sha256Alg, 32, 1}, []byte{0x05, 0x00}))})
	add("rsa-pss-parameters-absent", verdictAlg, seedSpec{signers: one(pki.rsa, sha256o), post: setSigAlg(pkcs7.OIDEncryptionAlgorithmRSAPSS, asn1.RawValue{})})
	// The "trailing data after RSASSA-PSS parameters" check has no seed: Parse
	// hands the library a Parameters value that is exactly one ASN.1 element,
	// so no parsed token can carry trailing bytes there.
	return out
}

// pkcs7SeedDigestTable returns "name sha256(der)" lines, in scenario order.
func pkcs7SeedDigestTable(scs []pkcs7VerifyScenario) []string {
	lines := make([]string, 0, len(scs))
	for _, sc := range scs {
		lines = append(lines, fmt.Sprintf("%-52s %x", sc.name, sha256.Sum256(sc.der)))
	}
	return lines
}

// pkcs7ScenarioIndex maps sha256(der) to a scenario, for exact-input verdicts
// inside the fuzz body.
func pkcs7ScenarioIndex(scs []pkcs7VerifyScenario) map[[32]byte]*pkcs7VerifyScenario {
	idx := make(map[[32]byte]*pkcs7VerifyScenario, len(scs))
	for i := range scs {
		idx[sha256.Sum256(scs[i].der)] = &scs[i]
	}
	return idx
}

// --- unit tests (ordinary tests of the deterministic builder) -----------------

// TestPKCS7VerifyScenarios checks every scenario against the library through
// all four verify entry points, so a wrong expectation in the table is found
// here and not as a false fuzz failure.
func TestPKCS7VerifyScenarios(t *testing.T) {
	pki := cachedPKCS7SeedPKI(t)
	scs := buildPKCS7VerifyScenarios(t, pki)
	seen := map[string]bool{}
	for _, sc := range scs {
		if seen[sc.name] {
			t.Fatalf("duplicate scenario name %q", sc.name)
		}
		seen[sc.name] = true
		t.Run(sc.name, func(t *testing.T) { checkPKCS7Scenario(t, pki, sc, sc.der) })
	}
	if len(scs) < 50 {
		t.Fatalf("only %d scenarios: table shrank", len(scs))
	}
}

// checkPKCS7Scenario parses der and asserts the scenario's expectations on the
// four verify entry points. der is a parameter so the corpus files on disk can
// be checked against the same expectations.
func checkPKCS7Scenario(t *testing.T, pki *pkcs7SeedPKI, sc pkcs7VerifyScenario, der []byte) {
	t.Helper()
	p7, err := pkcs7.Parse(der)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if sc.supply {
		p7.Content = sc.content
	}
	// The fuzz oracle must hold on every seed (no false positives) ...
	if p7o, run := runVerifyEntryPoints(t, der, sc.content, sc.supply, pki.roots); p7o != nil {
		checkVerifyOracle(t, p7o, run, pki.roots, der)
	}
	if sc.verdictAny() {
		// Still execute every entry point: the seed exists to reach lines.
		_ = p7.Verify()
		_ = p7.VerifyWithChain(pki.roots)
		_ = p7.VerifyWithChainAtTime(nil, verifyFuzzFixedTime)
		_ = p7.VerifyWithChainAtTime(pki.roots, verifyFuzzFixedTime)
		return
	}
	if sc.content != nil && !bytes.Equal(p7.Content, sc.content) {
		t.Fatalf("p7.Content = %q, want %q", p7.Content, sc.content)
	}
	if got := signerCertsOf(p7); !sameCerts(got, sc.signers) {
		t.Fatalf("signer certificates do not match the scenario's (got %d, want %d)", len(got), len(sc.signers))
	}
	if got := classifyVerifyErr(p7.Verify()); got != sc.verify {
		t.Errorf("Verify: verdict %q, want %q (err: %v)", got, sc.verify, p7.Verify())
	}
	if got := classifyVerifyErr(p7.VerifyWithChainAtTime(nil, verifyFuzzFixedTime)); got != sc.verify {
		t.Errorf("VerifyWithChainAtTime(nil): verdict %q, want %q", got, sc.verify)
	}
	wantChainOK := sc.verify == verdictOK
	if err := p7.VerifyWithChain(pki.roots); (err == nil) != wantChainOK {
		t.Errorf("VerifyWithChain(roots): err %v, want ok=%v", err, wantChainOK)
	}
	if err := p7.VerifyWithChainAtTime(pki.roots, verifyFuzzFixedTime); (err == nil) != wantChainOK {
		t.Errorf("VerifyWithChainAtTime(roots): err %v, want ok=%v", err, wantChainOK)
	}
}

func (sc pkcs7VerifyScenario) verdictAny() bool { return sc.verify == verdictAny }

// signerCertsOf returns, per signer of p7, the certificate carried in the
// token that matches the signer's issuer and serial (nil when the token has
// none), derived from the raw issuer bytes and serial number.
func signerCertsOf(p7 *pkcs7.PKCS7) []*x509.Certificate {
	out := make([]*x509.Certificate, len(p7.Signers))
	for i, s := range p7.Signers {
		for _, c := range p7.Certificates {
			if c.SerialNumber.Cmp(s.IssuerAndSerialNumber.SerialNumber) == 0 &&
				bytes.Equal(c.RawIssuer, s.IssuerAndSerialNumber.IssuerName.FullBytes) {
				out[i] = c
				break
			}
		}
	}
	return out
}

// sameCerts reports whether got (one entry per signer, nil = token carries no
// certificate for it) agrees with want. A nil entry is not compared: the
// scenarios that omit a certificate on purpose still name its intended owner.
func sameCerts(got, want []*x509.Certificate) bool {
	if len(got) != len(want) {
		return false
	}
	// Order-insensitive: SignerInfos is a SET OF, so the library may emit the
	// signers in another order than they were added.
	for _, g := range got {
		if g == nil {
			continue
		}
		if !slices.ContainsFunc(want, g.Equal) {
			return false
		}
	}
	return true
}

// TestPKCS7VerifyOracleFlagsInvalidSeeds is the red half of the oracle check:
// for every seed that is built as invalid for a reason the oracle models, the
// independent re-derivation of an acceptance must report a violated fact. If
// the library ever accepted one of these tokens, FuzzPKCS7Verify would fail.
// ML-DSA is not modelled by the oracle and is excluded by name.
func TestPKCS7VerifyOracleFlagsInvalidSeeds(t *testing.T) {
	pki := cachedPKCS7SeedPKI(t)
	flagged := 0
	for _, sc := range buildPKCS7VerifyScenarios(t, pki) {
		switch sc.verify {
		case verdictDigest, verdictSig, verdictTime, verdictAttr, verdictNoCert, verdictNoSigner:
		default:
			continue
		}
		if strings.HasPrefix(sc.name, "mldsa44") || strings.Contains(sc.name, "oid-ed25519") {
			continue
		}
		p7, err := pkcs7.Parse(sc.der)
		if err != nil {
			t.Fatalf("%s: Parse: %v", sc.name, err)
		}
		if sc.supply {
			p7.Content = sc.content
		}
		if msg := verifyAcceptedFacts(p7); msg == "" {
			t.Errorf("%s: built as %q but the independent re-derivation found nothing wrong", sc.name, sc.verify)
		} else {
			flagged++
		}
	}
	if flagged < 15 {
		t.Fatalf("only %d invalid seeds flagged: the oracle check is too narrow", flagged)
	}
}

// TestPKCS7VerifyScenarioSeedsDeterministic builds the CA and every token twice
// from scratch and requires identical bytes. -v prints the sha256 table.
func TestPKCS7VerifyScenarioSeedsDeterministic(t *testing.T) {
	first := buildPKCS7VerifyScenarios(t, newPKCS7SeedPKI(t))
	second := buildPKCS7VerifyScenarios(t, newPKCS7SeedPKI(t))
	if len(first) != len(second) {
		t.Fatalf("scenario count differs between builds: %d vs %d", len(first), len(second))
	}
	for i := range first {
		if first[i].name != second[i].name || !bytes.Equal(first[i].der, second[i].der) {
			t.Errorf("scenario %q is not deterministic: sha256 %x vs %x", first[i].name, sha256.Sum256(first[i].der), sha256.Sum256(second[i].der))
		}
	}
	for _, line := range pkcs7SeedDigestTable(first) {
		t.Log(line)
	}
}

// --- corpus files ---------------------------------------------------------------

const verifyCorpusDir = "testdata/fuzz/FuzzPKCS7Verify"

func encodeCorpusFile(der []byte) []byte {
	return []byte("go test fuzz v1\n[]byte(" + strconv.Quote(string(der)) + ")\nuint8(0)\nuint8(0)\n")
}

func decodeCorpusFile(b []byte) ([]byte, error) {
	s := string(b)
	const head = "go test fuzz v1\n[]byte("
	const tail = ")\nuint8(0)\nuint8(0)\n"
	if !strings.HasPrefix(s, head) || !strings.HasSuffix(s, tail) {
		return nil, errors.New("not a []byte, uint8(0), uint8(0) corpus entry")
	}
	q, err := strconv.Unquote(strings.TrimSuffix(strings.TrimPrefix(s, head), tail))
	return []byte(q), err
}

// TestPKCS7VerifySeedCorpusFiles keeps testdata/fuzz/FuzzPKCS7Verify in step
// with the scenario table. Run with PKCS7_VERIFY_WRITE_SEEDS=1 to (re)write the
// files; without it the test checks that every scenario has a file and that
// each file still satisfies its scenario's expectations (byte equality is not
// required: a toolchain change may legitimately re-encode a signature).
func TestPKCS7VerifySeedCorpusFiles(t *testing.T) {
	pki := cachedPKCS7SeedPKI(t)
	scs := buildPKCS7VerifyScenarios(t, pki)
	if os.Getenv("PKCS7_VERIFY_WRITE_SEEDS") == "1" {
		if err := os.MkdirAll(verifyCorpusDir, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, sc := range scs {
			if err := os.WriteFile(filepath.Join(verifyCorpusDir, "seed-"+sc.name), encodeCorpusFile(sc.der), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		t.Logf("wrote %d seed files to %s", len(scs), verifyCorpusDir)
	}
	for _, sc := range scs {
		raw, err := os.ReadFile(filepath.Join(verifyCorpusDir, "seed-"+sc.name))
		if err != nil {
			t.Errorf("scenario %q has no corpus file (%v); run with PKCS7_VERIFY_WRITE_SEEDS=1", sc.name, err)
			continue
		}
		der, err := decodeCorpusFile(raw)
		if err != nil {
			t.Errorf("corpus file for %q: %v", sc.name, err)
			continue
		}
		t.Run(sc.name, func(t *testing.T) { checkPKCS7Scenario(t, pki, sc, der) })
	}
	entries, err := os.ReadDir(verifyCorpusDir)
	if err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{}
	for _, sc := range scs {
		known["seed-"+sc.name] = true
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "seed-") && !known[e.Name()] {
			t.Errorf("corpus file %s has no scenario", e.Name())
		}
	}
}
