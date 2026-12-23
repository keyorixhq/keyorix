package libconformance

// Strengthened oracle: observable-output oracle for the signing harnesses (AddSigner,
// AddSignerChain, SignWithoutAttr, Finish). The token produced by the library is
// Parsed back and compared field by field with an expectation computed from the
// request: certificates and their order, issuer/serial of the signer, digest and
// signature algorithm OIDs, the set of signed and unsigned attributes, message digest
// (computed here with crypto/sha*), signing time, content / detached content.
//
// What this does NOT verify: the signature bytes themselves (checked only through the
// library's own VerifyWithChain on the cases that must verify), interoperability with other
// implementations, DSA signature verification (x509 cannot verify DSA), the unused
// SignerInfoConfig fields of SignWithoutAttr (the library ignores config there), and
// SetEncryptionAlgorithm in AddSigner/AddSignerChain (the library ignores it there).

import (
	"bytes"
	"crypto"
	"crypto/dsa" //nolint:staticcheck // SA1019: DSA is the legacy algorithm under test (the signer must refuse it)
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"
)

// signer configuration variants
const (
	cfgDefault = iota
	cfgExplicitTime
	cfgSkipTime
	cfgSkipTimeWithExplicit
	cfgTwoExplicitTimes
	cfgSkipCerts
	cfgExtraAttrs
	cfgDetached
	cfgSHA256
	cfgSHA384
	cfgSHA512
	numCfgs
)

const numSignScen = numLeaves * numCfgs

// special (non-table) scenarios appended after the table
const (
	specialNonSigner  = iota // key that is not a crypto.Signer
	specialFakeSigner        // crypto.Signer with an unsupported public key type
	specialDSA               // DSA private key
	numSpecial
)

// parent chain variants (AddSignerChain)
const (
	parNone = iota
	parInter
	parInterRoot
	parRoot
	parBogus
	numPars
)

var (
	oidExtraSigned   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}
	oidExtraUnsigned = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 2}
)

var (
	signTime1 = time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	signTime2 = time.Date(2027, 7, 16, 13, 0, 0, 0, time.UTC)
)

type signEntry int

const (
	entrySigner signEntry = iota // AddSigner
	entryChain                   // AddSignerChain with parents
	entryNoAttr                  // SignWithoutAttr
)

type signReq struct {
	leaf   int
	cfg    int
	par    int
	entry  signEntry
	remove bool // RemoveAuthenticatedAttributes before Finish
	encOID asn1.ObjectIdentifier
}

func hashOf(oid asn1.ObjectIdentifier, data []byte) ([]byte, bool) {
	switch {
	case oid.Equal(pkcs7.OIDDigestAlgorithmSHA1):
		s := sha1.Sum(data)
		return s[:], true
	case oid.Equal(pkcs7.OIDDigestAlgorithmSHA256):
		s := sha256.Sum256(data)
		return s[:], true
	case oid.Equal(pkcs7.OIDDigestAlgorithmSHA384):
		s := sha512.Sum384(data)
		return s[:], true
	case oid.Equal(pkcs7.OIDDigestAlgorithmSHA512):
		s := sha512.Sum512(data)
		return s[:], true
	}
	return nil, false
}

// expectedAlgs returns the digest and signature algorithm OIDs a signer with this key
// type must produce for the requested digest (nil = SHA-1 default).
func expectedAlgs(leaf int, digest asn1.ObjectIdentifier) (dig, sig asn1.ObjectIdentifier) {
	if digest == nil {
		digest = pkcs7.OIDDigestAlgorithmSHA1
	}
	pick := func(sha1o, sha256o, sha384o, sha512o asn1.ObjectIdentifier) asn1.ObjectIdentifier {
		switch {
		case digest.Equal(pkcs7.OIDDigestAlgorithmSHA1):
			return sha1o
		case digest.Equal(pkcs7.OIDDigestAlgorithmSHA256):
			return sha256o
		case digest.Equal(pkcs7.OIDDigestAlgorithmSHA384):
			return sha384o
		}
		return sha512o
	}
	switch leaf {
	case leafRSA:
		return digest, pick(pkcs7.OIDEncryptionAlgorithmRSASHA1, pkcs7.OIDEncryptionAlgorithmRSASHA256, pkcs7.OIDEncryptionAlgorithmRSASHA384, pkcs7.OIDEncryptionAlgorithmRSASHA512)
	case leafEd25519:
		return digest, pkcs7.OIDEncryptionAlgorithmEDDSA25519
	case leafMLDSA:
		return pkcs7.OIDDigestAlgorithmSHA512, pkcs7.OIDSignatureAlgorithmMLDSA44
	}
	return digest, pick(pkcs7.OIDDigestAlgorithmECDSASHA1, pkcs7.OIDDigestAlgorithmECDSASHA256, pkcs7.OIDDigestAlgorithmECDSASHA384, pkcs7.OIDDigestAlgorithmECDSASHA512)
}

func cfgDigest(cfg int) asn1.ObjectIdentifier {
	switch cfg {
	case cfgSHA256:
		return pkcs7.OIDDigestAlgorithmSHA256
	case cfgSHA384:
		return pkcs7.OIDDigestAlgorithmSHA384
	case cfgSHA512:
		return pkcs7.OIDDigestAlgorithmSHA512
	}
	return nil
}

func parentsFor(pki *strongPKI, par int) []*x509.Certificate {
	switch par {
	case parInter:
		return []*x509.Certificate{pki.inter}
	case parInterRoot:
		return []*x509.Certificate{pki.inter, pki.root}
	case parRoot:
		return []*x509.Certificate{pki.root}
	case parBogus:
		return []*x509.Certificate{pki.leaves[leafPlain].cert}
	}
	return nil
}

// parentsValid says whether the library must accept this parent list for this leaf.
func parentsValid(pki *strongPKI, leaf, par int) bool {
	l := pki.leaves[leaf]
	switch par {
	case parNone:
		return true
	case parInter, parInterRoot:
		return l.viaInt
	case parRoot:
		return !l.viaInt
	}
	return false
}

// signImpl performs the signing call(s) under test and returns the finished token.
type signImpl func(pki *strongPKI, rq signReq, content []byte) ([]byte, error)

func cfgFor(rq signReq) pkcs7.SignerInfoConfig {
	cfg := pkcs7.SignerInfoConfig{}
	tm := func(t time.Time) pkcs7.Attribute {
		return pkcs7.Attribute{Type: pkcs7.OIDAttributeSigningTime, Value: t}
	}
	switch rq.cfg {
	case cfgExplicitTime:
		cfg.ExtraSignedAttributes = []pkcs7.Attribute{tm(signTime1)}
	case cfgSkipTime:
		cfg.SkipSigningTime = true
	case cfgSkipTimeWithExplicit:
		cfg.SkipSigningTime = true
		cfg.ExtraSignedAttributes = []pkcs7.Attribute{tm(signTime1)}
	case cfgTwoExplicitTimes:
		cfg.ExtraSignedAttributes = []pkcs7.Attribute{tm(signTime1), tm(signTime2)}
	case cfgSkipCerts:
		cfg.SkipCertificates = true
	case cfgExtraAttrs:
		cfg.ExtraSignedAttributes = []pkcs7.Attribute{{Type: oidExtraSigned, Value: "extra-signed"}}
		cfg.ExtraUnsignedAttributes = []pkcs7.Attribute{{Type: oidExtraUnsigned, Value: "extra-unsigned"}}
	}
	return cfg
}

func realSign(pki *strongPKI, rq signReq, content []byte) ([]byte, error) {
	sd, err := pkcs7.NewSignedData(content)
	if err != nil {
		return nil, err
	}
	if d := cfgDigest(rq.cfg); d != nil {
		sd.SetDigestAlgorithm(d)
	}
	if rq.encOID != nil {
		sd.SetEncryptionAlgorithm(rq.encOID)
	}
	l := pki.leaves[rq.leaf]
	switch rq.entry {
	case entrySigner:
		err = sd.AddSigner(l.cert, l.key, cfgFor(rq))
	case entryChain:
		err = sd.AddSignerChain(l.cert, l.key, parentsFor(pki, rq.par), cfgFor(rq))
	case entryNoAttr:
		err = sd.SignWithoutAttr(l.cert, l.key, cfgFor(rq))
	}
	if err != nil {
		return nil, err
	}
	if rq.remove {
		sd.RemoveAuthenticatedAttributes()
	}
	if rq.cfg == cfgDetached {
		sd.Detach()
	}
	return sd.Finish()
}

// checkSignRequest runs one request and compares the observable output.
func checkSignRequest(tb testing.TB, impl signImpl, rq signReq, content []byte) string {
	pki := getStrongPKI(tb)
	l := pki.leaves[rq.leaf]
	desc := fmt.Sprintf("leaf=%s cfg=%d par=%d entry=%d remove=%v len=%d", l.name, rq.cfg, rq.par, rq.entry, rq.remove, len(content))
	before := time.Now().UTC().Add(-2 * time.Second)
	arg := append([]byte(nil), content...)
	der, err := impl(pki, rq, arg)
	after := time.Now().UTC().Add(2 * time.Second)
	if !bytes.Equal(arg, content) {
		return fmt.Sprintf("signing modified the caller's content (%s)", desc)
	}

	if rq.entry == entryChain && !parentsValid(pki, rq.leaf, rq.par) {
		const wantErr = "certificate signature from parent is invalid"
		if err == nil || !strings.Contains(err.Error(), wantErr) || der != nil {
			return fmt.Sprintf("a parent list that does not chain must fail with %q and no output (%s): err=%v len=%d", wantErr, desc, err, len(der))
		}
		return ""
	}
	if err != nil {
		return fmt.Sprintf("signing failed on a valid request (%s): %v", desc, err)
	}
	p7, perr := pkcs7.Parse(der)
	if perr != nil {
		return fmt.Sprintf("Parse rejects our own output (%s): %v", desc, perr)
	}
	if rq.cfg == cfgDetached {
		if len(p7.Content) != 0 {
			return fmt.Sprintf("detached message carries content (%s)", desc)
		}
	} else if !bytes.Equal(p7.Content, content) {
		return fmt.Sprintf("content in the message differs from the signed content (%s): %d vs %d bytes", desc, len(p7.Content), len(content))
	}
	// certificates in order: signer, then parents. SignWithoutAttr always embeds exactly the signer.
	var wantCerts []*x509.Certificate
	switch {
	case rq.entry == entryNoAttr:
		wantCerts = []*x509.Certificate{l.cert}
	case rq.cfg == cfgSkipCerts:
	case rq.entry == entryChain:
		wantCerts = append([]*x509.Certificate{l.cert}, parentsFor(pki, rq.par)...)
	default:
		wantCerts = []*x509.Certificate{l.cert}
	}
	if len(p7.Certificates) != len(wantCerts) {
		return fmt.Sprintf("%d certificates in the message, want %d (%s)", len(p7.Certificates), len(wantCerts), desc)
	}
	for i := range wantCerts {
		if !bytes.Equal(p7.Certificates[i].Raw, wantCerts[i].Raw) {
			return fmt.Sprintf("certificate %d differs from the expected one (%s)", i, desc)
		}
	}
	if len(p7.Signers) != 1 {
		return fmt.Sprintf("%d signers, want 1 (%s)", len(p7.Signers), desc)
	}
	si := p7.Signers[0]
	dig, sig := expectedAlgs(rq.leaf, cfgDigest(rq.cfg))
	if rq.encOID != nil && rq.entry == entryNoAttr && rq.leaf != leafMLDSA {
		sig = rq.encOID
	}
	if !si.DigestAlgorithm.Algorithm.Equal(dig) {
		return fmt.Sprintf("digest algorithm %v, want %v (%s)", si.DigestAlgorithm.Algorithm, dig, desc)
	}
	if !si.DigestEncryptionAlgorithm.Algorithm.Equal(sig) {
		return fmt.Sprintf("signature algorithm %v, want %v (%s)", si.DigestEncryptionAlgorithm.Algorithm, sig, desc)
	}
	if len(si.EncryptedDigest) == 0 {
		return fmt.Sprintf("empty signature (%s)", desc)
	}
	if si.IssuerAndSerialNumber.SerialNumber == nil || si.IssuerAndSerialNumber.SerialNumber.Cmp(l.cert.SerialNumber) != 0 {
		return fmt.Sprintf("signer serial number differs (%s)", desc)
	}
	if !bytes.Equal(si.IssuerAndSerialNumber.IssuerName.FullBytes, l.cert.RawIssuer) {
		return fmt.Sprintf("signer issuer name differs from the certificate's issuer (%s)", desc)
	}

	hasAttrs := rq.entry != entryNoAttr && !rq.remove
	if !hasAttrs {
		if len(si.AuthenticatedAttributes) != 0 {
			return fmt.Sprintf("%d authenticated attributes, want none (%s)", len(si.AuthenticatedAttributes), desc)
		}
	} else {
		wantTime := 1 // signing-time attributes expected
		switch rq.cfg {
		case cfgSkipTime, cfgSkipTimeWithExplicit:
			wantTime = 0
		}
		wantExtra := 0
		if rq.cfg == cfgExtraAttrs {
			wantExtra = 1
		}
		if want := 2 + wantTime + wantExtra; len(si.AuthenticatedAttributes) != want {
			return fmt.Sprintf("%d authenticated attributes, want %d (%s)", len(si.AuthenticatedAttributes), want, desc)
		}
		var nCT, nMD, nST, nExtra int
		for _, a := range si.AuthenticatedAttributes {
			switch {
			case a.Type.Equal(pkcs7.OIDAttributeContentType):
				nCT++
				var o asn1.ObjectIdentifier
				if _, e := asn1.Unmarshal(a.Value.Bytes, &o); e != nil || !o.Equal(pkcs7.OIDData) {
					return fmt.Sprintf("content-type attribute is %v (%v), want id-data (%s)", o, e, desc)
				}
			case a.Type.Equal(pkcs7.OIDAttributeMessageDigest):
				nMD++
				var d []byte
				if _, e := asn1.Unmarshal(a.Value.Bytes, &d); e != nil {
					return fmt.Sprintf("message-digest attribute does not decode (%s): %v", desc, e)
				}
				want, ok := hashOf(dig, content)
				if !ok || !bytes.Equal(d, want) {
					return fmt.Sprintf("message-digest attribute is not the digest of the content (%s)", desc)
				}
			case a.Type.Equal(pkcs7.OIDAttributeSigningTime):
				nST++
				var tm time.Time
				if _, e := asn1.Unmarshal(a.Value.Bytes, &tm); e != nil {
					return fmt.Sprintf("signing-time attribute does not decode (%s): %v", desc, e)
				}
				switch rq.cfg {
				case cfgExplicitTime, cfgTwoExplicitTimes:
					if !tm.Equal(signTime1) {
						return fmt.Sprintf("signing time %v, want the first explicit value %v (%s)", tm, signTime1, desc)
					}
				default:
					if tm.Before(before) || tm.After(after) {
						return fmt.Sprintf("default signing time %v is not the current time (%s)", tm, desc)
					}
				}
			case a.Type.Equal(oidExtraSigned):
				nExtra++
			}
		}
		if nCT != 1 || nMD != 1 || nST != wantTime || nExtra != wantExtra {
			return fmt.Sprintf("attribute multiplicities ct=%d md=%d st=%d (want %d) extra=%d (%s)", nCT, nMD, nST, wantTime, nExtra, desc)
		}
	}
	wantUnsigned := 0
	if rq.cfg == cfgExtraAttrs && rq.entry != entryNoAttr {
		wantUnsigned = 1
	}
	if len(si.UnauthenticatedAttributes) != wantUnsigned {
		return fmt.Sprintf("%d unauthenticated attributes, want %d (%s)", len(si.UnauthenticatedAttributes), wantUnsigned, desc)
	}
	if wantUnsigned == 1 && !si.UnauthenticatedAttributes[0].Type.Equal(oidExtraUnsigned) {
		return fmt.Sprintf("wrong unauthenticated attribute type (%s)", desc)
	}
	return checkSignVerifies(pki, rq, p7, content, desc)
}

// checkSignVerifies: the message verifies against the root exactly when the scenario says it must.
func checkSignVerifies(pki *strongPKI, rq signReq, p7 *pkcs7.PKCS7, content []byte, desc string) string {
	l := pki.leaves[rq.leaf]
	if rq.cfg == cfgDetached {
		p7.Content = append([]byte(nil), content...)
	}
	err := p7.VerifyWithChain(pki.roots)
	if rq.remove {
		if err == nil {
			return fmt.Sprintf("message with authenticated attributes removed after signing verifies (%s)", desc)
		}
		return ""
	}
	// the chain is checked at the signing time attribute when there is one, otherwise at now
	chainTime := time.Now()
	if rq.entry != entryNoAttr && (rq.cfg == cfgExplicitTime || rq.cfg == cfgTwoExplicitTimes) {
		chainTime = signTime1
	}
	can := !chainTime.Before(l.nb) && !chainTime.After(l.na)
	if rq.entry != entryNoAttr && rq.cfg == cfgSkipCerts {
		can = false // no certificate in the message
	}
	if l.viaInt && !(rq.entry == entryChain && (rq.par == parInter || rq.par == parInterRoot)) {
		can = false // the intermediate is not in the message
	}
	if can && err != nil {
		return fmt.Sprintf("our own signed message does not verify (%s): %v", desc, err)
	}
	if !can && err == nil {
		return fmt.Sprintf("message verifies although it must not (%s)", desc)
	}
	return ""
}

type fakeSigner struct{}

func (fakeSigner) Public() crypto.PublicKey { return struct{ X int }{1} }
func (fakeSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("planted: must never be called")
}

var (
	dsaOnce sync.Once
	dsaKey  *dsa.PrivateKey
)

func getDSAKey(tb testing.TB) *dsa.PrivateKey {
	dsaOnce.Do(func() {
		var p dsa.Parameters
		if err := dsa.GenerateParameters(&p, rand.Reader, dsa.L1024N160); err != nil {
			tb.Fatal(err)
		}
		k := &dsa.PrivateKey{PublicKey: dsa.PublicKey{Parameters: p}}
		if err := dsa.GenerateKey(k, rand.Reader); err != nil {
			tb.Fatal(err)
		}
		dsaKey = k
	})
	return dsaKey
}

type specialImpl func(entry signEntry, key any, content []byte) ([]byte, error)

func realSpecial(entry signEntry, key any, content []byte) ([]byte, error) {
	sd, err := pkcs7.NewSignedData(content)
	if err != nil {
		return nil, err
	}
	cert := getStrongPKI(nil2tb{}).leaves[leafPlain].cert
	switch entry {
	case entrySigner:
		err = sd.AddSigner(cert, key, pkcs7.SignerInfoConfig{})
	case entryChain:
		err = sd.AddSignerChain(cert, key, nil, pkcs7.SignerInfoConfig{})
	default:
		err = sd.SignWithoutAttr(cert, key, pkcs7.SignerInfoConfig{})
	}
	if err != nil {
		return nil, err
	}
	return sd.Finish()
}

// checkSignSpecial: key kinds outside the certificate table.
func checkSignSpecial(tb testing.TB, impl specialImpl, entry signEntry, which int, content []byte) string {
	desc := fmt.Sprintf("special=%d entry=%d", which, entry)
	switch which {
	case specialNonSigner:
		der, err := impl(entry, "not a key", content)
		if err == nil || der != nil || !strings.Contains(err.Error(), "does not implement crypto.Signer") {
			return fmt.Sprintf("a key that is not a crypto.Signer must be refused (%s): err=%v len=%d", desc, err, len(der))
		}
	case specialFakeSigner:
		der, err := impl(entry, fakeSigner{}, content)
		if err == nil || der != nil || !strings.Contains(err.Error(), "unknown key type") {
			return fmt.Sprintf("a signer with an unsupported public key type must be refused (%s): err=%v len=%d", desc, err, len(der))
		}
	case specialDSA:
		key := getDSAKey(tb)
		der, err := impl(entry, key, content)
		if err != nil {
			return fmt.Sprintf("DSA signing failed (%s): %v", desc, err)
		}
		p7, perr := pkcs7.Parse(der)
		if perr != nil || len(p7.Signers) != 1 {
			return fmt.Sprintf("DSA output does not parse to one signer (%s): %v", desc, perr)
		}
		si := p7.Signers[0]
		if !si.DigestEncryptionAlgorithm.Algorithm.Equal(pkcs7.OIDDigestAlgorithmDSA) || !si.DigestAlgorithm.Algorithm.Equal(pkcs7.OIDDigestAlgorithmSHA1) {
			return fmt.Sprintf("DSA signer algorithms %v / %v (%s)", si.DigestEncryptionAlgorithm.Algorithm, si.DigestAlgorithm.Algorithm, desc)
		}
		var rs struct{ R, S *big.Int }
		if rest, e := asn1.Unmarshal(si.EncryptedDigest, &rs); e != nil || len(rest) != 0 || rs.R.Sign() <= 0 || rs.S.Sign() <= 0 || rs.R.Cmp(key.Q) >= 0 || rs.S.Cmp(key.Q) >= 0 {
			return fmt.Sprintf("DSA signature is not a valid (r, s) pair below q (%s): %v", desc, e)
		}
		// independent check of the DSA signature over what was signed: the content itself for the
		// no-attribute entry, the DER SET of the signed attributes otherwise
		signed := content
		if entry != entryNoAttr {
			type attr struct {
				Type  asn1.ObjectIdentifier
				Value asn1.RawValue `asn1:"set"`
			}
			var as []attr
			for _, a := range si.AuthenticatedAttributes {
				as = append(as, attr{a.Type, a.Value})
			}
			enc, e := asn1.Marshal(struct {
				A []attr `asn1:"set"`
			}{as})
			var raw asn1.RawValue
			if _, e2 := asn1.Unmarshal(enc, &raw); e != nil || e2 != nil {
				return fmt.Sprintf("harness: cannot re-encode attributes (%s): %v %v", desc, e, e2)
			}
			signed = raw.Bytes
		}
		h, _ := hashOf(pkcs7.OIDDigestAlgorithmSHA1, signed)
		if !dsa.Verify(&key.PublicKey, h, rs.R, rs.S) {
			return fmt.Sprintf("DSA signature does not verify over the signed bytes (%s)", desc)
		}
		if entry != entryNoAttr {
			want, _ := hashOf(pkcs7.OIDDigestAlgorithmSHA1, content)
			for _, a := range si.AuthenticatedAttributes {
				var d []byte
				if a.Type.Equal(pkcs7.OIDAttributeMessageDigest) {
					if _, e := asn1.Unmarshal(a.Value.Bytes, &d); e != nil || !bytes.Equal(d, want) {
						return fmt.Sprintf("DSA message digest is not the digest of the content (%s)", desc)
					}
				}
			}
		}
	}
	return ""
}

func plantedSpecialBugs() map[string]specialImpl {
	return map[string]specialImpl{
		"refuses-nothing": func(entry signEntry, key any, content []byte) ([]byte, error) {
			der, err := realSpecial(entry, key, content)
			if err != nil {
				return []byte{0x30, 0x00}, nil
			}
			return der, err
		},
		"refuses-dsa": func(entry signEntry, key any, content []byte) ([]byte, error) {
			if _, ok := key.(*dsa.PrivateKey); ok {
				return nil, errors.New("planted")
			}
			return realSpecial(entry, key, content)
		},
		"wrong-error-kind": func(entry signEntry, key any, content []byte) ([]byte, error) {
			der, err := realSpecial(entry, key, content)
			if err != nil {
				return nil, errors.New("planted: other kind")
			}
			return der, nil
		},
		"dsa-signs-wrong-content": func(entry signEntry, key any, content []byte) ([]byte, error) {
			return realSpecial(entry, key, append(append([]byte(nil), content...), 'x'))
		},
	}
}

func plantedSignBugs() map[string]signImpl {
	mod := func(f func(rq *signReq, content *[]byte)) signImpl {
		return func(pki *strongPKI, rq signReq, content []byte) ([]byte, error) {
			c := content
			f(&rq, &c)
			return realSign(pki, rq, c)
		}
	}
	return map[string]signImpl{
		"skip-signing-time-ignored": mod(func(rq *signReq, _ *[]byte) {
			if rq.cfg == cfgSkipTime || rq.cfg == cfgSkipTimeWithExplicit {
				rq.cfg = cfgDefault
			}
		}),
		"explicit-signing-time-ignored": mod(func(rq *signReq, _ *[]byte) {
			if rq.cfg == cfgExplicitTime || rq.cfg == cfgTwoExplicitTimes {
				rq.cfg = cfgDefault
			}
		}),
		"skip-certificates-ignored": mod(func(rq *signReq, _ *[]byte) {
			if rq.cfg == cfgSkipCerts {
				rq.cfg = cfgDefault
			}
		}),
		"digest-algorithm-ignored": mod(func(rq *signReq, _ *[]byte) {
			if cfgDigest(rq.cfg) != nil {
				rq.cfg = cfgDefault
			}
		}),
		"parents-dropped": mod(func(rq *signReq, _ *[]byte) { rq.par = parNone }),
		"extra-attributes-dropped": mod(func(rq *signReq, _ *[]byte) {
			if rq.cfg == cfgExtraAttrs {
				rq.cfg = cfgDefault
			}
		}),
		"detach-ignored": mod(func(rq *signReq, _ *[]byte) {
			if rq.cfg == cfgDetached {
				rq.cfg = cfgDefault
			}
		}),
		"attributes-not-removed": mod(func(rq *signReq, _ *[]byte) { rq.remove = false }),
		"signs-modified-content": mod(func(_ *signReq, c *[]byte) { *c = append(append([]byte(nil), *c...), 'x') }),
		"wrong-signer-certificate": mod(func(rq *signReq, _ *[]byte) {
			if rq.leaf == leafRSA {
				rq.leaf = leafPlain
			}
		}),
		"encryption-algorithm-ignored": mod(func(rq *signReq, _ *[]byte) { rq.encOID = nil }),
		"no-signer-added": func(pki *strongPKI, rq signReq, content []byte) ([]byte, error) {
			sd, err := pkcs7.NewSignedData(content)
			if err != nil {
				return nil, err
			}
			return sd.Finish()
		},
		"invalid-parents-accepted": func(pki *strongPKI, rq signReq, content []byte) ([]byte, error) {
			if rq.entry == entryChain && !parentsValid(pki, rq.leaf, rq.par) {
				rq.par = parNone
			}
			return realSign(pki, rq, content)
		},
		"errors-swallowed": func(pki *strongPKI, rq signReq, content []byte) ([]byte, error) {
			der, err := realSign(pki, rq, content)
			if err != nil {
				return nil, nil
			}
			return der, err
		},
		"content-modified-by-signer": func(pki *strongPKI, rq signReq, content []byte) ([]byte, error) {
			der, err := realSign(pki, rq, content)
			if len(content) > 0 {
				content[0] ^= 0xff
			}
			return der, err
		},
	}
}

// signScenario decodes scen/par into a request (kind of entry given). special >= 0 means a special case.
func signScenario(scen, par uint8, entry signEntry, remove bool) (rq signReq, special int) {
	n := int(scen) % (numSignScen + numSpecial)
	if n >= numSignScen {
		return signReq{}, n - numSignScen
	}
	rq = signReq{leaf: n % numLeaves, cfg: n / numLeaves, entry: entry, remove: remove}
	if entry == entryChain {
		rq.par = int(par) % numPars
	}
	if entry == entryNoAttr {
		// SignWithoutAttr ignores the signer config: only the digest / signature-algorithm variants apply
		switch rq.cfg % 5 {
		case 0:
			rq.cfg = cfgDefault
		case 1:
			rq.cfg = cfgSHA256
		case 2:
			rq.cfg = cfgSHA384
		case 3:
			rq.cfg = cfgSHA512
		case 4:
			rq.cfg = cfgSHA256
			if rq.leaf == leafRSA {
				rq.encOID = pkcs7.OIDEncryptionAlgorithmRSA
			}
		}
	}
	return rq, -1
}

func checkSignScenario(tb testing.TB, impl signImpl, sp specialImpl, entry signEntry, scen, par uint8, remove bool, content []byte) string {
	rq, special := signScenario(scen, par, entry, remove)
	if special >= 0 {
		return checkSignSpecial(tb, sp, entry, special, content)
	}
	return checkSignRequest(tb, impl, rq, content)
}

func signGrid(tb testing.TB, impl signImpl, sp specialImpl, entry signEntry) string {
	for scen := 1; scen <= numSignScen+numSpecial; scen++ {
		for par := range numPars {
			if entry != entryChain && par > 0 {
				break
			}
			for _, remove := range []bool{false, true} {
				if entry == entryNoAttr && remove {
					continue
				}
				if m := checkSignScenario(tb, impl, sp, entry, uint8(scen), uint8(par), remove, []byte("str1-sign-content")); m != "" {
					return m
				}
			}
		}
	}
	return ""
}

func signPositiveControl(t *testing.T, entry signEntry) {
	t.Helper()
	if m := signGrid(t, realSign, realSpecial, entry); m != "" {
		t.Fatalf("oracle fires on the unchanged library: %s", m)
	}
	irrelevant := func(name string) bool {
		switch name {
		case "parents-dropped", "invalid-parents-accepted":
			return entry != entryChain
		case "attributes-not-removed":
			return entry == entryNoAttr
		case "skip-signing-time-ignored", "explicit-signing-time-ignored", "skip-certificates-ignored", "extra-attributes-dropped", "detach-ignored":
			return entry == entryNoAttr // SignWithoutAttr ignores the config
		case "encryption-algorithm-ignored":
			return entry != entryNoAttr
		case "errors-swallowed":
			return entry != entryChain // only invalid parent lists are errors in the table; key errors are the special cases
		}
		return false
	}
	for name, bug := range plantedSignBugs() {
		if irrelevant(name) {
			continue
		}
		if m := signGrid(t, bug, realSpecial, entry); m == "" {
			t.Errorf("planted bug %q is not caught by the oracle", name)
		}
	}
	for name, bug := range plantedSpecialBugs() {
		if m := signGrid(t, realSign, bug, entry); m == "" {
			t.Errorf("planted special-key bug %q is not caught by the oracle", name)
		}
	}
}

func TestPositiveControl_PKCS7Sign(t *testing.T)          { signPositiveControl(t, entrySigner) }
func TestPositiveControl_PKCS7SignWithChain(t *testing.T) { signPositiveControl(t, entryChain) }
func TestPositiveControl_PKCS7SignWithoutAttr(t *testing.T) {
	signPositiveControl(t, entryNoAttr)
}
