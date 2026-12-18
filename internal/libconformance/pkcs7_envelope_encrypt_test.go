package libconformance

// Strengthened oracle: Encrypt / EncryptUsingPSK / DecryptUsingPSK constructed oracles (see
// envelope_scenarios_test.go for the shared fixtures and the list of what is NOT verified).

import (
	"bytes"
	"crypto/aes"
	"crypto/des"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/digitorus/pkcs7"
)

// ---- DER structure decoding with the harness's own types ----

type derContentInfo struct {
	Type    asn1.ObjectIdentifier
	Content asn1.RawValue `asn1:"tag:0,explicit"`
}

type derECI struct {
	Type    asn1.ObjectIdentifier
	Alg     pkix.AlgorithmIdentifier
	Content asn1.RawValue `asn1:"tag:0,optional"`
}

type derEnveloped struct {
	Version    int
	Recipients []asn1.RawValue `asn1:"set"`
	ECI        derECI
}

type derEncrypted struct {
	Version int
	ECI     derECI
}

type derGCMParams struct {
	Nonce  []byte `asn1:"tag:4"`
	ICVLen int
}

func blockSize(alg int) int {
	if alg == 0 {
		return des.BlockSize
	}
	return aes.BlockSize
}

// checkECI validates an EncryptedContentInfo against the content that was encrypted.
func checkECI(eci derECI, alg int, content []byte) string {
	if !eci.Type.Equal(pkcs7.OIDData) {
		return fmt.Sprintf("inner content type %v, want id-data", eci.Type)
	}
	if !eci.Alg.Algorithm.Equal(envAlgOIDs[alg]) {
		return fmt.Sprintf("content-encryption algorithm %v, want %s (%v)", eci.Alg.Algorithm, envAlgNames[alg], envAlgOIDs[alg])
	}
	var ct []byte
	if rest, err := asn1.Unmarshal(eci.Content.Bytes, &ct); err != nil || len(rest) != 0 {
		return fmt.Sprintf("encrypted content is not one OCTET STRING: %v", err)
	}
	if algIsCBC(alg) {
		if len(eci.Alg.Parameters.Bytes) != blockSize(alg) {
			return fmt.Sprintf("IV length %d, want %d", len(eci.Alg.Parameters.Bytes), blockSize(alg))
		}
		bs := blockSize(alg)
		if want := (len(content)/bs + 1) * bs; len(ct) != want {
			return fmt.Sprintf("CBC ciphertext length %d for %d bytes of content, want %d", len(ct), len(content), want)
		}
	} else {
		var gp derGCMParams
		if _, err := asn1.Unmarshal(eci.Alg.Parameters.Bytes, &gp); err != nil {
			return fmt.Sprintf("GCM parameters: %v", err)
		}
		if len(gp.Nonce) != 12 || gp.ICVLen != 16 {
			return fmt.Sprintf("GCM nonce %d bytes, ICV length %d (want 12 and 16)", len(gp.Nonce), gp.ICVLen)
		}
		if len(ct) != len(content)+16 {
			return fmt.Sprintf("GCM ciphertext length %d for %d bytes of content, want %d", len(ct), len(content), len(content)+16)
		}
	}
	if len(content) >= 16 && bytes.Contains(ct, content) {
		return "plaintext visible in the ciphertext"
	}
	return ""
}

// ---- Encrypt ----

type encImpl func(content []byte, rcpts []*x509.Certificate) ([]byte, error)

func realEncrypt(content []byte, rcpts []*x509.Certificate) ([]byte, error) {
	return pkcs7.Encrypt(content, rcpts)
}

type encCase struct {
	name  string
	rcpts func(p *envPKI) []*x509.Certificate
	kem   bool
}

var encCases = []encCase{
	{"rsa", func(p *envPKI) []*x509.Certificate { return []*x509.Certificate{p.rsaA.cert} }, false},
	{"two-rsa", func(p *envPKI) []*x509.Certificate { return []*x509.Certificate{p.rsaA.cert, p.rsaB.cert} }, false},
	{"kem768", func(p *envPKI) []*x509.Certificate { return []*x509.Certificate{p.kem768Cert} }, true},
	{"kem1024", func(p *envPKI) []*x509.Certificate { return []*x509.Certificate{p.kem1024Cert} }, true},
	{"rsa-and-kem", func(p *envPKI) []*x509.Certificate { return []*x509.Certificate{p.rsaA.cert, p.kem768Cert} }, true},
	{"unknown-algorithm", func(p *envPKI) []*x509.Certificate { return []*x509.Certificate{p.rsaA.cert} }, false},
}

const numEncScen = 5 * 6

// openAs decrypts p7 as recipient i of rcpts (using the matching private key).
func openAs(p *envPKI, p7 *pkcs7.PKCS7, c *x509.Certificate) ([]byte, error) {
	switch c {
	case p.rsaA.cert:
		return p7.Decrypt(c, p.rsaA.key)
	case p.rsaB.cert:
		return p7.Decrypt(c, p.rsaB.key)
	case p.kem768Cert:
		return p7.Decrypt(c, p.kem768)
	case p.kem1024Cert:
		return p7.Decrypt(c, p.kem1024)
	}
	return nil, errors.New("harness: unknown recipient")
}

func checkEncryptScenario(tb testing.TB, impl encImpl, scen uint8, content []byte) string {
	p := getEnvPKI(tb)
	n := int(scen) % numEncScen
	alg, cs := n%5, encCases[n/5]
	rcpts := cs.rcpts(p)
	desc := fmt.Sprintf("alg=%s case=%s len=%d", envAlgNames[alg], cs.name, len(content))
	set := envAlgs[alg]
	if cs.name == "unknown-algorithm" {
		set = 99
	}
	var der, der2 []byte
	var err, err2 error
	var after int
	arg1, arg2 := append([]byte(nil), content...), append([]byte(nil), content...)
	algMu.Lock()
	old := pkcs7.ContentEncryptionAlgorithm
	algMu.Unlock()
	withAlg(set, func() {
		der, err = impl(arg1, rcpts)
		der2, err2 = impl(arg2, rcpts)
		after = pkcs7.ContentEncryptionAlgorithm
	})
	algMu.Lock()
	restored := pkcs7.ContentEncryptionAlgorithm == old
	algMu.Unlock()
	if !restored {
		return "harness could not restore pkcs7.ContentEncryptionAlgorithm"
	}
	if after != set {
		return fmt.Sprintf("Encrypt changed the package variable ContentEncryptionAlgorithm from %d to %d (%s)", set, after, desc)
	}
	if !bytes.Equal(arg1, content) || !bytes.Equal(arg2, content) {
		return fmt.Sprintf("Encrypt modified its content argument (%s)", desc)
	}
	if cs.name == "unknown-algorithm" {
		if err != pkcs7.ErrUnsupportedEncryptionAlgorithm || der != nil {
			return fmt.Sprintf("unknown algorithm: want ErrUnsupportedEncryptionAlgorithm and no output (%s): err=%v len=%d", desc, err, len(der))
		}
		return ""
	}
	if cs.kem && !algIsAESCBC(alg) {
		if err == nil || !strings.Contains(err.Error(), "requires AES-CBC") || der != nil {
			return fmt.Sprintf("ML-KEM recipient without AES-CBC must fail with a clear error and no output (%s): err=%v len=%d", desc, err, len(der))
		}
		return ""
	}
	if err != nil || err2 != nil {
		return fmt.Sprintf("Encrypt failed on a valid request (%s): %v / %v", desc, err, err2)
	}
	if bytes.Equal(der, der2) {
		return fmt.Sprintf("two encryptions of the same content are byte-identical: no fresh key/IV (%s)", desc)
	}
	var ci derContentInfo
	if rest, e := asn1.Unmarshal(der, &ci); e != nil || len(rest) != 0 {
		return fmt.Sprintf("output is not one DER ContentInfo (%s): %v", desc, e)
	}
	if !ci.Type.Equal(pkcs7.OIDEnvelopedData) {
		return fmt.Sprintf("outer content type %v, want enveloped-data (%s)", ci.Type, desc)
	}
	var env derEnveloped
	if rest, e := asn1.Unmarshal(ci.Content.Bytes, &env); e != nil || len(rest) != 0 {
		return fmt.Sprintf("EnvelopedData does not decode (%s): %v", desc, e)
	}
	wantVer := 0
	if cs.kem {
		wantVer = 3
	}
	if env.Version != wantVer {
		return fmt.Sprintf("EnvelopedData version %d, want %d (%s)", env.Version, wantVer, desc)
	}
	if len(env.Recipients) != len(rcpts) {
		return fmt.Sprintf("%d RecipientInfos for %d recipients (%s)", len(env.Recipients), len(rcpts), desc)
	}
	if m := checkECI(env.ECI, alg, content); m != "" {
		return fmt.Sprintf("%s (%s)", m, desc)
	}
	p7, perr := pkcs7.Parse(der)
	if perr != nil {
		return fmt.Sprintf("Parse rejects the Encrypt output (%s): %v", desc, perr)
	}
	for i, r := range rcpts {
		got, derr := openAs(p, p7, r)
		if derr != nil || !bytes.Equal(got, content) {
			return fmt.Sprintf("ROUND TRIP FAILED for recipient %d (%s): %v (%d bytes back, want %d)", i, desc, derr, len(got), len(content))
		}
	}
	return ""
}

func plantedEncryptBugs() map[string]encImpl {
	prev := map[string][]byte{}
	return map[string]encImpl{
		"no-encryption": func(content []byte, r []*x509.Certificate) ([]byte, error) { return content, nil },
		"drops-second-recipient": func(content []byte, r []*x509.Certificate) ([]byte, error) {
			if len(r) > 1 {
				r = r[:1]
			}
			return pkcs7.Encrypt(content, r)
		},
		"ignores-package-algorithm": func(content []byte, r []*x509.Certificate) ([]byte, error) {
			old := pkcs7.ContentEncryptionAlgorithm
			pkcs7.ContentEncryptionAlgorithm = pkcs7.EncryptionAlgorithmDESCBC
			defer func() { pkcs7.ContentEncryptionAlgorithm = old }()
			return pkcs7.Encrypt(content, r)
		},
		"swallows-unsupported-algorithm": func(content []byte, r []*x509.Certificate) ([]byte, error) {
			b, err := pkcs7.Encrypt(content, r)
			if errors.Is(err, pkcs7.ErrUnsupportedEncryptionAlgorithm) {
				return nil, nil
			}
			return b, err
		},
		"deterministic-output": func(content []byte, r []*x509.Certificate) ([]byte, error) {
			k := fmt.Sprintf("%x/%d/%d", content, len(r), pkcs7.ContentEncryptionAlgorithm)
			if b, ok := prev[k]; ok {
				return b, nil
			}
			b, err := pkcs7.Encrypt(content, r)
			if err == nil {
				prev[k] = b
			}
			return b, err
		},
		"encrypts-for-the-wrong-recipient": func(content []byte, r []*x509.Certificate) ([]byte, error) {
			if len(r) == 1 && r[0].SerialNumber.Int64() == 1 {
				p := getEnvPKI(nil2tb{})
				return pkcs7.Encrypt(content, []*x509.Certificate{p.rsaB.cert})
			}
			return pkcs7.Encrypt(content, r)
		},
		"kem-without-aes-cbc-allowed": func(content []byte, r []*x509.Certificate) ([]byte, error) {
			b, err := pkcs7.Encrypt(content, r)
			if err != nil && strings.Contains(err.Error(), "requires AES-CBC") {
				return []byte{0x30, 0x00}, nil
			}
			return b, err
		},
		"modifies-global-algorithm": func(content []byte, r []*x509.Certificate) ([]byte, error) {
			b, err := pkcs7.Encrypt(content, r)
			pkcs7.ContentEncryptionAlgorithm = pkcs7.EncryptionAlgorithmAES256GCM
			return b, err
		},
		"mutates-caller-content": func(content []byte, r []*x509.Certificate) ([]byte, error) {
			b, err := pkcs7.Encrypt(content, r)
			if len(content) > 0 {
				content[0] ^= 0xff
			}
			return b, err
		},
		"extra-trailing-garbage": func(content []byte, r []*x509.Certificate) ([]byte, error) {
			b, err := pkcs7.Encrypt(content, r)
			if err == nil {
				b = append(b, 0)
			}
			return b, err
		},
	}
}

// nil2tb lets planted bugs reach the shared fixtures (already built by then).
type nil2tb struct{ testing.TB }

func (nil2tb) Helper()                      {}
func (nil2tb) Fatal(args ...any)            { panic(fmt.Sprint(args...)) }
func (nil2tb) Fatalf(f string, args ...any) { panic(fmt.Sprintf(f, args...)) }

func encryptGrid(tb testing.TB, impl encImpl) string {
	for scen := 0; scen < numEncScen; scen++ {
		for _, n := range []int{0, 1, 7, 8, 15, 16, 17, 33} {
			c := bytes.Repeat([]byte{byte('a' + n%26)}, n)
			if m := checkEncryptScenario(tb, impl, uint8(scen), c); m != "" {
				return m
			}
		}
	}
	return ""
}

func addEncryptScenarioSeeds(f *testing.F) {
	for scen := 0; scen < numEncScen; scen++ {
		f.Add([]byte("str1-encrypt-content-0123456789"), uint8(scen))
		f.Add([]byte{}, uint8(scen))
	}
	// content lengths 0..40 for every content-encryption algorithm, single RSA recipient
	for alg := 0; alg < 5; alg++ {
		for n := 0; n <= 40; n++ {
			f.Add(bytes.Repeat([]byte{byte(n)}, n), uint8(alg))
		}
	}
}

func TestPositiveControl_PKCS7Encrypt(t *testing.T) {
	if m := encryptGrid(t, realEncrypt); m != "" {
		t.Fatalf("oracle fires on the unchanged library: %s", m)
	}
	for name, bug := range plantedEncryptBugs() {
		if m := encryptGrid(t, bug); m == "" {
			t.Errorf("planted bug %q is not caught by the oracle", name)
		}
	}
}

// ---- PSK ----

// pskKeyFor derives a key of the right length for alg from arbitrary fuzz bytes.
func pskKeyFor(alg int, seed []byte) []byte {
	n := map[int]int{0: 8, 3: 16, 4: 32}[alg]
	k := make([]byte, n)
	for i := range k {
		k[i] = byte(i * 7)
		if len(seed) > 0 {
			k[i] ^= seed[i%len(seed)]
		}
	}
	return k
}

type pskEncImpl func(content, key []byte) ([]byte, error)

func realPSKEncrypt(content, key []byte) ([]byte, error) { return pkcs7.EncryptUsingPSK(content, key) }

const numPSKEncScen = 5 * 3

func checkEncryptPSKScenario(tb testing.TB, impl pskEncImpl, scen uint8, content, rawKey []byte) string {
	n := int(scen) % numPSKEncScen
	alg, keyMode := n%5, n/5
	var key []byte
	switch keyMode {
	case 0:
		key = pskKeyFor(alg, rawKey)
	case 1:
		key = rawKey
	case 2:
		key = nil
	}
	desc := fmt.Sprintf("alg=%s keyMode=%d keylen=%d nil=%v len=%d", envAlgNames[alg], keyMode, len(key), key == nil, len(content))
	var der, der2 []byte
	var err, err2 error
	var after int
	withAlg(envAlgs[alg], func() {
		der, err = impl(append([]byte(nil), content...), key)
		der2, err2 = impl(append([]byte(nil), content...), key)
		after = pkcs7.ContentEncryptionAlgorithm
	})
	if after != envAlgs[alg] {
		return fmt.Sprintf("EncryptUsingPSK changed ContentEncryptionAlgorithm (%s)", desc)
	}
	// DES needs 8 bytes; the GCM entries accept any AES key size (16/24/32): the library does not tie
	// the key length to the algorithm OID (a documented library property, deliberately not asserted)
	validLen := func(n int) bool {
		if alg == 0 {
			return n == 8
		}
		return n == 16 || n == 24 || n == 32
	}
	switch {
	case key == nil:
		if err != pkcs7.ErrPSKNotProvided || der != nil {
			return fmt.Sprintf("nil key: want ErrPSKNotProvided and no output (%s): %v", desc, err)
		}
		return ""
	case algIsCBC(alg) && alg != 0:
		if err != pkcs7.ErrUnsupportedEncryptionAlgorithm || der != nil {
			return fmt.Sprintf("AES-CBC is not supported for PSK: want ErrUnsupportedEncryptionAlgorithm (%s): %v", desc, err)
		}
		return ""
	case !validLen(len(key)):
		if err == nil || der != nil {
			return fmt.Sprintf("WRONG KEY SIZE ACCEPTED (%s): err=%v len=%d", desc, err, len(der))
		}
		return ""
	}
	if err != nil || err2 != nil {
		return fmt.Sprintf("EncryptUsingPSK failed on a valid request (%s): %v / %v", desc, err, err2)
	}
	if bytes.Equal(der, der2) {
		return fmt.Sprintf("two encryptions byte-identical: no fresh IV/nonce (%s)", desc)
	}
	var ci derContentInfo
	if rest, e := asn1.Unmarshal(der, &ci); e != nil || len(rest) != 0 {
		return fmt.Sprintf("output is not one DER ContentInfo (%s): %v", desc, e)
	}
	if !ci.Type.Equal(pkcs7.OIDEncryptedData) {
		return fmt.Sprintf("outer content type %v, want encrypted-data (%s)", ci.Type, desc)
	}
	var ed derEncrypted
	if rest, e := asn1.Unmarshal(ci.Content.Bytes, &ed); e != nil || len(rest) != 0 {
		return fmt.Sprintf("EncryptedData does not decode (%s): %v", desc, e)
	}
	if ed.Version != 0 {
		return fmt.Sprintf("EncryptedData version %d, want 0 (%s)", ed.Version, desc)
	}
	if m := checkECI(ed.ECI, alg, content); m != "" {
		return fmt.Sprintf("%s (%s)", m, desc)
	}
	p7, perr := pkcs7.Parse(der)
	if perr != nil {
		return fmt.Sprintf("Parse rejects the EncryptUsingPSK output (%s): %v", desc, perr)
	}
	got, derr := p7.DecryptUsingPSK(key)
	if derr != nil || !bytes.Equal(got, content) {
		return fmt.Sprintf("PSK ROUND TRIP FAILED (%s): %v", desc, derr)
	}
	return ""
}

func plantedPSKEncryptBugs() map[string]pskEncImpl {
	return map[string]pskEncImpl{
		"nil-key-accepted": func(c, k []byte) ([]byte, error) {
			if k == nil {
				k = make([]byte, 8)
			}
			return pkcs7.EncryptUsingPSK(c, k)
		},
		"ignores-key": func(c, k []byte) ([]byte, error) {
			return pkcs7.EncryptUsingPSK(c, pskKeyFor(pkcs7.ContentEncryptionAlgorithm, []byte("fixed")))
		},
		"swallows-wrong-key-size": func(c, k []byte) ([]byte, error) {
			b, err := pkcs7.EncryptUsingPSK(c, k)
			if err != nil && k != nil && !errors.Is(err, pkcs7.ErrUnsupportedEncryptionAlgorithm) {
				return []byte{0x30, 0x00}, nil
			}
			return b, err
		},
		"cbc-silently-supported": func(c, k []byte) ([]byte, error) {
			b, err := pkcs7.EncryptUsingPSK(c, k)
			if errors.Is(err, pkcs7.ErrUnsupportedEncryptionAlgorithm) {
				return nil, nil
			}
			return b, err
		},
		"nil-key-different-error": func(c, k []byte) ([]byte, error) {
			if k == nil {
				return nil, errors.New("planted")
			}
			return pkcs7.EncryptUsingPSK(c, k)
		},
		"extra-trailing-byte": func(c, k []byte) ([]byte, error) {
			b, err := pkcs7.EncryptUsingPSK(c, k)
			if err == nil {
				b = append(b, 0)
			}
			return b, err
		},
		"mutates-global": func(c, k []byte) ([]byte, error) {
			b, err := pkcs7.EncryptUsingPSK(c, k)
			pkcs7.ContentEncryptionAlgorithm = pkcs7.EncryptionAlgorithmDESCBC
			return b, err
		},
	}
}

func encryptPSKGrid(tb testing.TB, impl pskEncImpl) string {
	for scen := 0; scen < numPSKEncScen; scen++ {
		for _, n := range []int{0, 1, 8, 15, 16, 31} {
			c := bytes.Repeat([]byte{byte('a' + n%26)}, n)
			for _, key := range [][]byte{{}, []byte("seedkey"), pskKeyFor(0, nil), pskKeyFor(3, nil), pskKeyFor(4, nil)} {
				if m := checkEncryptPSKScenario(tb, impl, uint8(scen), c, key); m != "" {
					return m
				}
			}
		}
	}
	return ""
}

func addEncryptPSKScenarioSeeds(f *testing.F) {
	seedKey := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	for scen := 0; scen < numPSKEncScen; scen++ {
		f.Add([]byte("str1-psk-content"), seedKey, uint8(scen))
		f.Add([]byte{}, seedKey, uint8(scen))
	}
	for alg := 0; alg < 5; alg++ {
		for n := 0; n <= 40; n += 3 {
			ka := alg
			if ka == 1 || ka == 2 {
				ka = 0 // CBC algorithms are unsupported for PSK: the key size is irrelevant there
			}
			f.Add(bytes.Repeat([]byte{byte(n)}, n), pskKeyFor(ka, seedKey), uint8(5+alg))
		}
	}
}

func TestPositiveControl_PKCS7EncryptUsingPSK(t *testing.T) {
	if m := encryptPSKGrid(t, realPSKEncrypt); m != "" {
		t.Fatalf("oracle fires on the unchanged library: %s", m)
	}
	for name, bug := range plantedPSKEncryptBugs() {
		if m := encryptPSKGrid(t, bug); m == "" {
			t.Errorf("planted bug %q is not caught by the oracle", name)
		}
	}
}

// ---- DecryptUsingPSK ----

type pskDecImpl func(p7 *pkcs7.PKCS7, key []byte) ([]byte, error)

func realPSKDecrypt(p7 *pkcs7.PKCS7, key []byte) ([]byte, error) { return p7.DecryptUsingPSK(key) }

var pskAlgs = [3]int{0, 3, 4}

const numPSKDecScen = 3 * 4 * 3

// message kinds for the PSK decryptor
const (
	pskMsgPSK = iota
	pskMsgEnveloped
	pskMsgSigned
)

func checkDecryptPSKScenario(tb testing.TB, impl pskDecImpl, scen, tamper uint8, content, seed []byte) string {
	p := getEnvPKI(tb)
	n := (int(scen) - 1) % numPSKDecScen
	alg := pskAlgs[n%3]
	keyCase := (n / 3) % 4 // 0 right key, 1 wrong key, 2 too short, 3 empty
	msg := n / 12
	tm := int(tamper) % 4 // 0 none, 1 last byte, 2 near end, 3 truncate
	desc := fmt.Sprintf("alg=%s keyCase=%d msg=%d tamper=%d len=%d", envAlgNames[alg], keyCase, msg, tm, len(content))
	right := pskKeyFor(alg, seed)
	var der []byte
	var err error
	switch msg {
	case pskMsgPSK:
		withAlg(envAlgs[alg], func() { der, err = pkcs7.EncryptUsingPSK(append([]byte(nil), content...), right) })
	case pskMsgEnveloped:
		withAlg(envAlgs[alg], func() { der, err = pkcs7.Encrypt(append([]byte(nil), content...), []*x509.Certificate{p.rsaA.cert}) })
	case pskMsgSigned:
		sd, e := pkcs7.NewSignedData(content)
		if e != nil {
			tb.Fatal(e)
		}
		l := getStrongPKI(tb).leaves[leafPlain]
		if e := sd.AddSigner(l.cert, l.key, pkcs7.SignerInfoConfig{}); e != nil {
			tb.Fatal(e)
		}
		der, err = sd.Finish()
	}
	if err != nil {
		return fmt.Sprintf("building the message failed (%s): %v", desc, err)
	}
	der = append([]byte(nil), der...)
	tampered := false
	switch tm {
	case 1:
		der[len(der)-1] ^= 1
		tampered = true
	case 2:
		der[len(der)-5] ^= 0x80
		tampered = true
	case 3:
		der = der[:len(der)-1]
		tampered = true
	}
	p7, perr := pkcs7.Parse(der)
	if perr != nil {
		if tm == 3 {
			return ""
		}
		return fmt.Sprintf("Parse rejects a harness-built message (%s): %v", desc, perr)
	}
	var key []byte
	switch keyCase {
	case 0:
		key = right
	case 1:
		key = append([]byte(nil), right...)
		key[0] ^= 0xff
	case 2:
		key = right[:len(right)-1]
	case 3:
		key = []byte{}
	}
	got, derr := impl(p7, key)
	if msg != pskMsgPSK {
		if !errors.Is(derr, pkcs7.ErrNotEncryptedContent) || got != nil {
			return fmt.Sprintf("a message that is not EncryptedData must give ErrNotEncryptedContent (%s): %v", desc, derr)
		}
		return ""
	}
	switch {
	case keyCase >= 2:
		var ae aes.KeySizeError
		var de des.KeySizeError
		if derr == nil || !(errors.As(derr, &ae) || errors.As(derr, &de)) {
			return fmt.Sprintf("INVALID KEY SIZE NOT REPORTED AS A KEY-SIZE ERROR (%s): %v", desc, derr)
		}
	case keyCase == 1 || tampered:
		if derr == nil && bytes.Equal(got, content) {
			return fmt.Sprintf("WRONG KEY / TAMPERED MESSAGE DECRYPTED TO THE ORIGINAL PLAINTEXT (%s)", desc)
		}
		if alg != 0 && derr == nil {
			return fmt.Sprintf("GCM accepted a wrong key or a tampered message (%s)", desc)
		}
	default:
		if derr != nil {
			return fmt.Sprintf("DecryptUsingPSK REJECTED A VALID MESSAGE (%s): %v", desc, derr)
		}
		if !bytes.Equal(got, content) {
			return fmt.Sprintf("PLAINTEXT MISMATCH (%s)", desc)
		}
	}
	if derr != nil && got != nil {
		return fmt.Sprintf("plaintext returned together with an error (%s)", desc)
	}
	return ""
}

func plantedPSKDecryptBugs() map[string]pskDecImpl {
	return map[string]pskDecImpl{
		"wrong-key-accepted": func(p7 *pkcs7.PKCS7, k []byte) ([]byte, error) {
			b, err := p7.DecryptUsingPSK(k)
			if err != nil {
				return []byte("x"), nil
			}
			return b, nil
		},
		"not-encrypted-different-kind": func(p7 *pkcs7.PKCS7, k []byte) ([]byte, error) {
			b, err := p7.DecryptUsingPSK(k)
			if errors.Is(err, pkcs7.ErrNotEncryptedContent) {
				return nil, errors.New("planted")
			}
			return b, err
		},
		"not-encrypted-accepted": func(p7 *pkcs7.PKCS7, k []byte) ([]byte, error) {
			b, err := p7.DecryptUsingPSK(k)
			if errors.Is(err, pkcs7.ErrNotEncryptedContent) {
				return []byte{}, nil
			}
			return b, err
		},
		"short-key-padded": func(p7 *pkcs7.PKCS7, k []byte) ([]byte, error) {
			if len(k) < 8 {
				k = append(append([]byte(nil), k...), make([]byte, 8-len(k))...)
			}
			return p7.DecryptUsingPSK(k)
		},
		"drops-last-plaintext-byte": func(p7 *pkcs7.PKCS7, k []byte) ([]byte, error) {
			b, err := p7.DecryptUsingPSK(k)
			if err == nil && len(b) > 0 {
				return b[:len(b)-1], nil
			}
			return b, err
		},
		"gcm-tag-ignored": func(p7 *pkcs7.PKCS7, k []byte) ([]byte, error) {
			b, err := p7.DecryptUsingPSK(k)
			if err != nil && strings.Contains(err.Error(), "authentication failed") {
				return []byte("x"), nil
			}
			return b, err
		},
	}
}

func decryptPSKGrid(tb testing.TB, impl pskDecImpl) string {
	for scen := 1; scen <= numPSKDecScen; scen++ {
		for tm := 0; tm < 4; tm++ {
			for _, c := range [][]byte{[]byte("str1-psk-plaintext"), nil, []byte("0123456789abcdef")} {
				if m := checkDecryptPSKScenario(tb, impl, uint8(scen), uint8(tm), c, []byte("seed")); m != "" {
					return m
				}
			}
		}
	}
	return ""
}

func addDecryptPSKScenarioSeeds(f *testing.F) {
	for scen := 1; scen <= numPSKDecScen; scen++ {
		f.Add([]byte("str1-psk-plaintext"), []byte("seed"), uint8(scen), uint8(0))
		f.Add([]byte("str1-psk-plaintext"), []byte("seed"), uint8(scen), uint8(1+scen%3))
	}
	f.Add([]byte{}, []byte("seed"), uint8(1), uint8(0))
	f.Add([]byte("0123456789abcdef"), []byte("seed"), uint8(1), uint8(0))
}

func TestPositiveControl_PKCS7DecryptUsingPSK(t *testing.T) {
	if m := decryptPSKGrid(t, realPSKDecrypt); m != "" {
		t.Fatalf("oracle fires on the unchanged library: %s", m)
	}
	for name, bug := range plantedPSKDecryptBugs() {
		if m := decryptPSKGrid(t, bug); m == "" {
			t.Errorf("planted bug %q is not caught by the oracle", name)
		}
	}
}
