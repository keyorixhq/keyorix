package libconformance

// Strengthened oracle: constructed-envelope oracle shared by the Decrypt, DecryptUsingPSK, Encrypt
// and EncryptUsingPSK harnesses.
//
// Envelopes are built with the library's own Encrypt/EncryptUsingPSK (the only public
// way to produce them); the expectation is independent of the library's decrypt path:
// the plaintext that was put in must come out unchanged, or the failure must be of the
// stated kind (sentinel error via errors.Is, or a fixed message fragment). Structure
// checks decode the DER with the harness's own asn1 types.
//
// What this does NOT verify: confidentiality (no attack on the cipher), interoperability
// with other CMS implementations, the exact error text beyond the stated fragments,
// RSA-OAEP / key-agreement recipients, AES-CBC encryptedData (EncryptUsingPSK cannot
// produce it), and nil recipient certificates (the library
// panics on them; not asserted).

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"testing"

	"github.com/digitorus/pkcs7"
)

// content-encryption algorithms in package-constant order
var envAlgs = [5]int{
	pkcs7.EncryptionAlgorithmDESCBC,
	pkcs7.EncryptionAlgorithmAES128CBC,
	pkcs7.EncryptionAlgorithmAES256CBC,
	pkcs7.EncryptionAlgorithmAES128GCM,
	pkcs7.EncryptionAlgorithmAES256GCM,
}

var envAlgNames = [5]string{"DES-CBC", "AES-128-CBC", "AES-256-CBC", "AES-128-GCM", "AES-256-GCM"}

var envAlgOIDs = [5]asn1.ObjectIdentifier{
	pkcs7.OIDEncryptionAlgorithmDESCBC,
	pkcs7.OIDEncryptionAlgorithmAES128CBC,
	pkcs7.OIDEncryptionAlgorithmAES256CBC,
	pkcs7.OIDEncryptionAlgorithmAES128GCM,
	pkcs7.OIDEncryptionAlgorithmAES256GCM,
}

func algIsCBC(i int) bool { return i <= 2 }
func algIsGCM(i int) bool { return i >= 3 }

// ML-KEM recipients need AES-CBC (not DES-CBC, not GCM)
func algIsAESCBC(i int) bool { return i == 1 || i == 2 }

// algMu serialises use of the process-wide pkcs7.ContentEncryptionAlgorithm.
var algMu sync.Mutex

// withAlg sets pkcs7.ContentEncryptionAlgorithm for the duration of fn and restores it
// afterwards, also when fn panics.
func withAlg(alg int, fn func()) {
	algMu.Lock()
	defer algMu.Unlock()
	old := pkcs7.ContentEncryptionAlgorithm
	defer func() { pkcs7.ContentEncryptionAlgorithm = old }()
	pkcs7.ContentEncryptionAlgorithm = alg
	fn()
}

type envPKI struct {
	rsaA, rsaB  *decryptFuzzCert
	ecKey       *ecdsa.PrivateKey
	kem768      *mlkem.DecapsulationKey768
	kem1024     *mlkem.DecapsulationKey1024
	kem768Cert  *x509.Certificate
	kem1024Cert *x509.Certificate
	kem768Cert2 *x509.Certificate // other cert for the same key: different serial
}

var (
	envOnce sync.Once
	envVal  *envPKI
)

func getEnvPKI(tb testing.TB) *envPKI {
	tb.Helper()
	envOnce.Do(func() { envVal = buildEnvPKI(tb) })
	if envVal == nil {
		tb.Fatal("envelope PKI could not be built")
	}
	return envVal
}

type spkiT struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

func fakeKEMCert(tb testing.TB, oid asn1.ObjectIdentifier, pub []byte, serial int64) *x509.Certificate {
	der, err := asn1.Marshal(spkiT{pkix.AlgorithmIdentifier{Algorithm: oid}, asn1.BitString{Bytes: pub, BitLength: len(pub) * 8}})
	if err != nil {
		tb.Fatal(err)
	}
	return &x509.Certificate{
		RawIssuer:               []byte{0x30, 0x00},
		RawSubjectPublicKeyInfo: der,
		SerialNumber:            big.NewInt(serial),
		SubjectKeyId:            []byte("str1-ml-kem-key-id"),
		KeyUsage:                x509.KeyUsageKeyEncipherment,
		PublicKeyAlgorithm:      x509.UnknownPublicKeyAlgorithm,
	}
}

func buildEnvPKI(tb testing.TB) *envPKI {
	a := buildDecryptFuzzCert(tb)
	b := rekeyDecryptCert(tb, 2, "STR1 Decrypt Recipient B") // other serial and subject
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	k768, err := mlkem.GenerateKey768()
	if err != nil {
		tb.Fatal(err)
	}
	k1024, err := mlkem.GenerateKey1024()
	if err != nil {
		tb.Fatal(err)
	}
	return &envPKI{
		rsaA: a, rsaB: b, ecKey: ec, kem768: k768, kem1024: k1024,
		kem768Cert:  fakeKEMCert(tb, pkcs7.OIDKeyAlgorithmMLKEM768, k768.EncapsulationKey().Bytes(), 42),
		kem1024Cert: fakeKEMCert(tb, pkcs7.OIDKeyAlgorithmMLKEM1024, k1024.EncapsulationKey().Bytes(), 43),
		kem768Cert2: fakeKEMCert(tb, pkcs7.OIDKeyAlgorithmMLKEM768, k768.EncapsulationKey().Bytes(), 44),
	}
}

func rekeyDecryptCert(tb testing.TB, serial int64, cn string) *decryptFuzzCert {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		tb.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
		NotBefore: strongDate(2000), NotAfter: strongDate(2100),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		tb.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		tb.Fatal(err)
	}
	return &decryptFuzzCert{cert: cert, key: key}
}

// ---------------- Decrypt scenarios ----------------

// decCase: who the envelope is addressed to and who tries to open it.
type decCase struct {
	name string
	// recipients of the envelope
	rcpts func(p *envPKI) []*x509.Certificate
	// the decryptor
	cert func(p *envPKI) *x509.Certificate
	key  func(p *envPKI) crypto.PrivateKey
	// expectation: "" success, otherwise a message fragment, or "sentinel:<name>"
	want string
}

var decCases = []decCase{
	{"rsa-single", func(p *envPKI) []*x509.Certificate { return []*x509.Certificate{p.rsaA.cert} },
		func(p *envPKI) *x509.Certificate { return p.rsaA.cert }, func(p *envPKI) crypto.PrivateKey { return p.rsaA.key }, ""},
	{"rsa-second-of-two", func(p *envPKI) []*x509.Certificate { return []*x509.Certificate{p.rsaB.cert, p.rsaA.cert} },
		func(p *envPKI) *x509.Certificate { return p.rsaA.cert }, func(p *envPKI) crypto.PrivateKey { return p.rsaA.key }, ""},
	{"rsa-first-of-two", func(p *envPKI) []*x509.Certificate { return []*x509.Certificate{p.rsaA.cert, p.rsaB.cert} },
		func(p *envPKI) *x509.Certificate { return p.rsaB.cert }, func(p *envPKI) crypto.PrivateKey { return p.rsaB.key }, ""},
	{"rsa-not-a-recipient", func(p *envPKI) []*x509.Certificate { return []*x509.Certificate{p.rsaA.cert} },
		func(p *envPKI) *x509.Certificate { return p.rsaB.cert }, func(p *envPKI) crypto.PrivateKey { return p.rsaB.key }, "no enveloped recipient"},
	{"rsa-wrong-key", func(p *envPKI) []*x509.Certificate { return []*x509.Certificate{p.rsaA.cert} },
		func(p *envPKI) *x509.Certificate { return p.rsaA.cert }, func(p *envPKI) crypto.PrivateKey { return p.rsaB.key }, "decryption"},
	{"rsa-nil-cert", func(p *envPKI) []*x509.Certificate { return []*x509.Certificate{p.rsaA.cert} },
		func(p *envPKI) *x509.Certificate { return nil }, func(p *envPKI) crypto.PrivateKey { return p.rsaA.key }, "certificate is nil"},
	{"kem768", func(p *envPKI) []*x509.Certificate { return []*x509.Certificate{p.kem768Cert} },
		func(p *envPKI) *x509.Certificate { return p.kem768Cert }, func(p *envPKI) crypto.PrivateKey { return p.kem768 }, ""},
	{"kem1024", func(p *envPKI) []*x509.Certificate { return []*x509.Certificate{p.kem1024Cert} },
		func(p *envPKI) *x509.Certificate { return p.kem1024Cert }, func(p *envPKI) crypto.PrivateKey { return p.kem1024 }, ""},
	{"mixed-rsa-opens", func(p *envPKI) []*x509.Certificate { return []*x509.Certificate{p.rsaA.cert, p.kem768Cert} },
		func(p *envPKI) *x509.Certificate { return p.rsaA.cert }, func(p *envPKI) crypto.PrivateKey { return p.rsaA.key }, ""},
	{"mixed-kem-opens", func(p *envPKI) []*x509.Certificate { return []*x509.Certificate{p.rsaA.cert, p.kem768Cert} },
		func(p *envPKI) *x509.Certificate { return p.kem768Cert }, func(p *envPKI) crypto.PrivateKey { return p.kem768 }, ""},
	{"mixed-kem-first-kem-opens", func(p *envPKI) []*x509.Certificate { return []*x509.Certificate{p.kem768Cert, p.rsaA.cert} },
		func(p *envPKI) *x509.Certificate { return p.kem768Cert }, func(p *envPKI) crypto.PrivateKey { return p.kem768 }, ""},
	{"kem768-opened-with-kem1024-key", func(p *envPKI) []*x509.Certificate { return []*x509.Certificate{p.kem768Cert} },
		func(p *envPKI) *x509.Certificate { return p.kem768Cert }, func(p *envPKI) crypto.PrivateKey { return p.kem1024 }, "does not match private key"},
	{"kem-key-but-rsa-only-recipients", func(p *envPKI) []*x509.Certificate { return []*x509.Certificate{p.rsaA.cert} },
		func(p *envPKI) *x509.Certificate { return p.kem768Cert }, func(p *envPKI) crypto.PrivateKey { return p.kem768 }, "must use version 3"},
	{"kem-other-cert", func(p *envPKI) []*x509.Certificate { return []*x509.Certificate{p.kem768Cert} },
		func(p *envPKI) *x509.Certificate { return p.kem768Cert2 }, func(p *envPKI) crypto.PrivateKey { return p.kem768 }, "no enveloped recipient"},
	{"unsupported-private-key-type", func(p *envPKI) []*x509.Certificate { return []*x509.Certificate{p.rsaA.cert} },
		func(p *envPKI) *x509.Certificate { return p.rsaA.cert }, func(p *envPKI) crypto.PrivateKey { return p.ecKey }, "sentinel:ErrUnsupportedAlgorithm"},
	{"not-an-enveloped-message", nil, func(p *envPKI) *x509.Certificate { return p.rsaA.cert }, func(p *envPKI) crypto.PrivateKey { return p.rsaA.key }, "sentinel:ErrNotEncryptedContent"},
}

var numDecCases = len(decCases)

// decrypt tampering variants
const (
	tamperNone = iota
	tamperLastByte
	tamperNearEnd
	tamperTruncate
	tamperVersion
	tamperWrongContentAlg
	numTampers
)

func caseUsesKEM(c decCase, p *envPKI) bool {
	if c.rcpts == nil {
		return false
	}
	for _, r := range c.rcpts(p) {
		if len(r.RawSubjectPublicKeyInfo) > 0 && r.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm {
			return true
		}
	}
	return false
}

var envCache sync.Map

// buildEnvelope returns the DER of an envelope for the recipients under alg (cached for short content).
func buildEnvelope(tb testing.TB, rcpts []*x509.Certificate, alg int, content []byte) ([]byte, error) {
	key := fmt.Sprintf("%d/%d/%x", len(rcpts), alg, content) + fmt.Sprint(certSerials(rcpts))
	if len(content) <= 32 {
		if v, ok := envCache.Load(key); ok {
			return v.([]byte), nil
		}
	}
	var der []byte
	var err error
	withAlg(envAlgs[alg], func() { der, err = pkcs7.Encrypt(append([]byte(nil), content...), rcpts) })
	if err == nil && len(content) <= 32 {
		envCache.Store(key, der)
	}
	return der, err
}

func certSerials(c []*x509.Certificate) []string {
	var s []string
	for _, x := range c {
		s = append(s, x.SerialNumber.String())
	}
	return s
}

// decImpl performs the library call under test.
type decImpl func(p7 *pkcs7.PKCS7, cert *x509.Certificate, key crypto.PrivateKey) ([]byte, error)

func realDecrypt(p7 *pkcs7.PKCS7, cert *x509.Certificate, key crypto.PrivateKey) ([]byte, error) {
	return p7.Decrypt(cert, key)
}

func errMatches(err error, want string) bool {
	switch {
	case want == "sentinel:ErrUnsupportedAlgorithm":
		return errors.Is(err, pkcs7.ErrUnsupportedAlgorithm)
	case want == "sentinel:ErrNotEncryptedContent":
		return errors.Is(err, pkcs7.ErrNotEncryptedContent)
	}
	return err != nil && strings.Contains(err.Error(), want)
}

// checkDecryptScenario: scen selects (algorithm, case), tamper selects the damage.
func checkDecryptScenario(tb testing.TB, p *envPKI, impl decImpl, scen, tamper uint8, content []byte) string {
	n := (int(scen) - 1) % (5 * numDecCases)
	alg, cs := n%5, decCases[n/5]
	tm := int(tamper) % numTampers
	desc := fmt.Sprintf("alg=%s case=%s tamper=%d len=%d", envAlgNames[alg], cs.name, tm, len(content))

	var der []byte
	if cs.rcpts == nil { // not an enveloped message: a signed message is built instead
		sd, err := pkcs7.NewSignedData(content)
		if err != nil {
			tb.Fatal(err)
		}
		if err := sd.AddSigner(getStrongPKI(tb).leaves[leafPlain].cert, getStrongPKI(tb).leaves[leafPlain].key, pkcs7.SignerInfoConfig{}); err != nil {
			tb.Fatal(err)
		}
		if der, err = sd.Finish(); err != nil {
			tb.Fatal(err)
		}
	} else {
		var err error
		der, err = buildEnvelope(tb, cs.rcpts(p), alg, content)
		if caseUsesKEM(cs, p) && !algIsAESCBC(alg) {
			if err == nil || !strings.Contains(err.Error(), "requires AES-CBC") {
				return fmt.Sprintf("ENCRYPT ACCEPTED ML-KEM RECIPIENT WITHOUT AES-CBC (%s): err=%v", desc, err)
			}
			return ""
		}
		if err != nil {
			return fmt.Sprintf("Encrypt failed on a valid request (%s): %v", desc, err)
		}
	}
	der = append([]byte(nil), der...)
	tampered := false
	switch tm {
	case tamperLastByte:
		der[len(der)-1] ^= 0x01
		tampered = true
	case tamperNearEnd:
		der[len(der)-5] ^= 0x80
		tampered = true
	case tamperTruncate:
		der = der[:len(der)-1]
		tampered = true
	case tamperVersion:
		// EnvelopedData.version of a KEM envelope is 3: patch it to 0 (same length)
		if i := bytes.Index(der, []byte{0x02, 0x01, 0x03}); i > 0 && i < 40 && cs.rcpts != nil {
			der[i+2] = 0x00
			tampered = true
		}
	case tamperWrongContentAlg:
		// replace the content-encryption OID by DES-EDE3-CBC's last arc? keep length: AES-128 -> AES-192 arc
		if cs.rcpts != nil && alg != 0 {
			oid, _ := asn1.Marshal(envAlgOIDs[alg])
			if i := bytes.Index(der, oid); i > 0 {
				der[i+len(oid)-1] = 0x63 // unassigned arc: unsupported algorithm
				tampered = true
			}
		}
	}
	p7, err := pkcs7.Parse(der)
	if err != nil {
		if tm == tamperTruncate {
			return "" // a truncated envelope may be rejected at parse time
		}
		return fmt.Sprintf("Parse rejects a harness-built message (%s): %v", desc, err)
	}
	got, derr := impl(p7, cs.cert(p), cs.key(p))

	switch {
	case cs.want != "":
		// the case is an error case regardless of tampering, except when the tamper changes the kind
		if derr == nil {
			return fmt.Sprintf("DECRYPT SUCCEEDED, expected failure %q (%s)", cs.want, desc)
		}
		if tm != tamperVersion && !(tm == tamperWrongContentAlg && strings.HasPrefix(cs.name, "kem")) && !errMatches(derr, cs.want) {
			return fmt.Sprintf("wrong error kind (%s): want %q, got %v", desc, cs.want, derr)
		}
		if got != nil {
			return fmt.Sprintf("plaintext returned together with an error (%s)", desc)
		}
		return ""
	case tampered:
		if tm == tamperVersion && caseUsesKEMOpen(cs) {
			if derr == nil || !strings.Contains(derr.Error(), "version 3") {
				return fmt.Sprintf("KEM envelope with version 0 not rejected as such (%s): %v", desc, derr)
			}
			return ""
		}
		if tm == tamperVersion {
			// RSA opener ignores the version: still decrypts
			if derr != nil || !bytes.Equal(got, content) {
				return fmt.Sprintf("version patch changed the RSA path (%s): %v", desc, derr)
			}
			return ""
		}
		if tm == tamperWrongContentAlg {
			if caseUsesKEMOpen(cs) {
				// the ML-KEM path names the AES-CBC requirement before it looks at the key
				if derr == nil || !strings.Contains(derr.Error(), "requires AES-CBC") {
					return fmt.Sprintf("unknown content-encryption algorithm on the ML-KEM path (%s): %v", desc, derr)
				}
				return ""
			}
			if derr == nil || !errors.Is(derr, pkcs7.ErrUnsupportedAlgorithm) {
				return fmt.Sprintf("unknown content-encryption algorithm not reported as ErrUnsupportedAlgorithm (%s): %v", desc, derr)
			}
			return ""
		}
		if algIsGCM(alg) && derr == nil {
			return fmt.Sprintf("TAMPERED GCM ENVELOPE WAS ACCEPTED (%s)", desc)
		}
		if derr == nil && bytes.Equal(got, content) {
			if algIsGCM(alg) {
				return fmt.Sprintf("TAMPERED GCM ENVELOPE DECRYPTED TO THE ORIGINAL PLAINTEXT (%s)", desc)
			}
			return fmt.Sprintf("TAMPERED CBC ENVELOPE DECRYPTED TO THE ORIGINAL PLAINTEXT (%s)", desc)
		}
		if derr != nil && got != nil {
			return fmt.Sprintf("plaintext returned together with an error (%s)", desc)
		}
		return ""
	default:
		if derr != nil {
			return fmt.Sprintf("DECRYPT REJECTED A VALID ENVELOPE (%s): %v", desc, derr)
		}
		if !bytes.Equal(got, content) {
			return fmt.Sprintf("PLAINTEXT MISMATCH (%s): got %d bytes, want %d", desc, len(got), len(content))
		}
		return ""
	}
}

func caseUsesKEMOpen(c decCase) bool {
	return strings.HasPrefix(c.name, "kem") || strings.Contains(c.name, "kem-opens")
}

// plantedDecryptBugs: known defects the oracle must catch.
func plantedDecryptBugs() map[string]decImpl {
	return map[string]decImpl{
		"returns-nothing-no-error": func(p7 *pkcs7.PKCS7, c *x509.Certificate, k crypto.PrivateKey) ([]byte, error) { return nil, nil },
		"ignores-recipient-selection": func(p7 *pkcs7.PKCS7, c *x509.Certificate, k crypto.PrivateKey) ([]byte, error) {
			b, err := p7.Decrypt(c, k)
			if err != nil && strings.Contains(err.Error(), "no enveloped recipient") {
				return []byte("x"), nil
			}
			return b, err
		},
		"ignores-gcm-auth": func(p7 *pkcs7.PKCS7, c *x509.Certificate, k crypto.PrivateKey) ([]byte, error) {
			b, err := p7.Decrypt(c, k)
			if err != nil && strings.Contains(err.Error(), "authentication failed") {
				return []byte("garbage"), nil
			}
			return b, err
		},
		"swallows-not-encrypted": func(p7 *pkcs7.PKCS7, c *x509.Certificate, k crypto.PrivateKey) ([]byte, error) {
			b, err := p7.Decrypt(c, k)
			if errors.Is(err, pkcs7.ErrNotEncryptedContent) {
				return nil, errors.New("planted: different error kind")
			}
			return b, err
		},
		"wrong-key-type-accepted": func(p7 *pkcs7.PKCS7, c *x509.Certificate, k crypto.PrivateKey) ([]byte, error) {
			b, err := p7.Decrypt(c, k)
			if errors.Is(err, pkcs7.ErrUnsupportedAlgorithm) {
				return nil, errors.New("planted: different error kind")
			}
			return b, err
		},
		"truncates-plaintext": func(p7 *pkcs7.PKCS7, c *x509.Certificate, k crypto.PrivateKey) ([]byte, error) {
			b, err := p7.Decrypt(c, k)
			if err == nil && len(b) > 0 {
				return b[:len(b)-1], nil
			}
			return b, err
		},
		"rejects-kem": func(p7 *pkcs7.PKCS7, c *x509.Certificate, k crypto.PrivateKey) ([]byte, error) {
			if _, ok := k.(*mlkem.DecapsulationKey768); ok {
				return nil, pkcs7.ErrUnsupportedAlgorithm
			}
			return p7.Decrypt(c, k)
		},
		"kem-version-not-checked": func(p7 *pkcs7.PKCS7, c *x509.Certificate, k crypto.PrivateKey) ([]byte, error) {
			b, err := p7.Decrypt(c, k)
			if err != nil && strings.Contains(err.Error(), "version 3") {
				return []byte("x"), nil
			}
			return b, err
		},
		"unknown-algorithm-accepted": func(p7 *pkcs7.PKCS7, c *x509.Certificate, k crypto.PrivateKey) ([]byte, error) {
			b, err := p7.Decrypt(c, k)
			if errors.Is(err, pkcs7.ErrUnsupportedAlgorithm) && c != nil && k != nil {
				if _, ec := k.(*ecdsa.PrivateKey); !ec {
					return []byte("x"), nil
				}
			}
			return b, err
		},
		"nil-cert-selects-first-recipient": func(p7 *pkcs7.PKCS7, c *x509.Certificate, k crypto.PrivateKey) ([]byte, error) {
			if c == nil {
				return []byte("x"), nil
			}
			return p7.Decrypt(c, k)
		},
		"wrong-key-accepted": func(p7 *pkcs7.PKCS7, c *x509.Certificate, k crypto.PrivateKey) ([]byte, error) {
			b, err := p7.Decrypt(c, k)
			if err != nil && strings.Contains(err.Error(), "decryption error") {
				return []byte("x"), nil
			}
			return b, err
		},
	}
}

func decryptGrid(tb testing.TB, impl decImpl) string {
	p := getEnvPKI(tb)
	for scen := 1; scen <= 5*numDecCases; scen++ {
		for tm := 0; tm < numTampers; tm++ {
			for _, content := range [][]byte{[]byte("str1-decrypt-plaintext"), nil, []byte("0123456789abcdef")} {
				if m := checkDecryptScenario(tb, p, impl, uint8(scen), uint8(tm), content); m != "" {
					return m
				}
			}
		}
	}
	return ""
}

func addDecryptScenarioSeeds(f *testing.F) {
	for scen := 1; scen <= 5*numDecCases; scen++ {
		f.Add([]byte("str1-decrypt-plaintext"), uint8(scen), uint8(tamperNone))
		f.Add([]byte("str1-decrypt-plaintext"), uint8(scen), uint8(1+scen%(numTampers-1)))
	}
	for scen := 1; scen <= 5*numDecCases; scen += 5 {
		f.Add([]byte{}, uint8(scen), uint8(tamperNone))
	}
	// block-aligned plaintext (full padding block) for each algorithm
	for alg := 0; alg < 5; alg++ {
		f.Add([]byte("0123456789abcdef"), uint8(1+alg), uint8(tamperNone))
	}
}

func TestPositiveControl_PKCS7Decrypt(t *testing.T) {
	if m := decryptGrid(t, realDecrypt); m != "" {
		t.Fatalf("oracle fires on the unchanged library: %s", m)
	}
	for name, bug := range plantedDecryptBugs() {
		if m := decryptGrid(t, bug); m == "" {
			t.Errorf("planted bug %q is not caught by the oracle", name)
		}
	}
}
