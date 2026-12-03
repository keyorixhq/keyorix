package localca

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"time"
)

// wipe overwrites b. Best effort; see RootKey.zero.
func wipe(b []byte) { clear(b) }

// RootKeyMode says what happens to the root key after the issuer is signed
// (ADR-126 2.3, decision 2). The zero value is RootKeyExport: an absent setting
// is export, never discard.
type RootKeyMode int

const (
	// RootKeyExport (default): the key leaves only as a passphrase-encrypted blob
	// for the operator's removable media, then is zeroed.
	RootKeyExport RootKeyMode = iota
	// RootKeyDiscard (explicit opt-in): the key is zeroed and exists nowhere.
	RootKeyDiscard
)

// ParseRootKeyMode reads the `root_key` setting: "" and "export" are export,
// "discard" is discard, anything else is an error.
func ParseRootKeyMode(s string) (RootKeyMode, error) {
	switch s {
	case "", "export":
		return RootKeyExport, nil
	case "discard":
		return RootKeyDiscard, nil
	}
	return RootKeyExport, newError(ProblemExportMalformed, nil, nil, "root_key must be \"export\" or \"discard\", got %q", s)
}

func (m RootKeyMode) String() string {
	if m == RootKeyDiscard {
		return "discard"
	}
	return "export"
}

// Export blob format (ADR-126 names no KDF or AEAD, so: PBKDF2-HMAC-SHA256 from
// the standard library, as the repo's KEK derivation does, and AES-256-GCM).
//
//	PEM type "KEYORIX ENCRYPTED ROOT KEY", body:
//	  magic "KXRK" | version 1 | kdf 1 (PBKDF2-HMAC-SHA256) | iterations uint32 BE |
//	  salt 16 | nonce 12 | AES-256-GCM(PKCS#8 root key), AAD = everything before the ciphertext
const (
	exportPEMType   = "KEYORIX ENCRYPTED ROOT KEY"
	exportMagic     = "KXRK"
	exportVersion   = 1
	kdfPBKDF2SHA256 = 1

	// ExportKDFIterations matches the repo's KEK derivation (OWASP 2023 for
	// PBKDF2-HMAC-SHA256).
	ExportKDFIterations = 600_000
	// maxKDFIterations bounds the cost an attacker-supplied blob can demand.
	maxKDFIterations = 10_000_000

	saltLen   = 16
	nonceLen  = 12
	headerLen = len(exportMagic) + 1 + 1 + 4 + saltLen + nonceLen

	// MinPassphraseLen is the shortest root-key passphrase accepted, in bytes.
	// Also the floor FIPS 140-3 mode puts on PBKDF2 input, so behaviour does not
	// depend on the mode.
	MinPassphraseLen = 14
)

// RootKey is the in-memory root of a CA being created or re-issued. Its private
// key is reachable only through the methods below: ExportEncrypted,
// VerifyExport-style checks and SignIssuerAndZero. There is no accessor.
//
// The key is held as its 32-byte P-256 scalar, a buffer this package owns and
// wipes; an *ecdsa.PrivateKey is rebuilt from it only for the instant of one
// signature or export (crypto/ecdsa gives no way to wipe its own copies, and
// ecdsa.PrivateKey.D is deprecated for exactly that kind of use).
type RootKey struct {
	cert    *x509.Certificate
	certDER []byte
	scalar  []byte
}

// signer rebuilds the transient signing key from the scalar.
func (r *RootKey) signer() (*ecdsa.PrivateKey, error) {
	if r.scalar == nil {
		return nil, newError(ProblemRootKeyGone, nil, nil, "the root key has already been wiped from memory")
	}
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), r.scalar)
	if err != nil {
		return nil, newError(ProblemKeyGeneration, err, nil, "the root key in memory is not a valid P-256 key")
	}
	return k, nil
}

// NewRoot generates a root key and its self-signed certificate for names.
// lifetime 0 means DefaultCALifetime. The clock must be plausible
// (ADR-126 2.14: no CA is created on an implausible clock).
func NewRoot(names []string, lifetime time.Duration, o VerifyOptions) (*RootKey, error) {
	if _, err := ParseNames(names); err != nil {
		return nil, err
	}
	now, err := o.checkClock()
	if err != nil {
		return nil, err
	}
	tmpl, err := RootTemplate(names, now, lifetime)
	if err != nil {
		return nil, err
	}
	key, err := newKey()
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, newError(ProblemKeyGeneration, err, nil, "the root certificate could not be signed")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, newError(ProblemMalformedCert, err, nil, "the new root certificate could not be read back")
	}
	scalar, err := key.Bytes()
	if err != nil {
		return nil, newError(ProblemKeyGeneration, err, nil, "the new root key could not be read back")
	}
	return &RootKey{cert: cert, certDER: der, scalar: scalar}, nil
}

// CertDER returns the root certificate (public).
func (r *RootKey) CertDER() []byte { return append([]byte(nil), r.certDER...) }

func newKey() (*ecdsa.PrivateKey, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, newError(ProblemKeyGeneration, err, nil, "the system random source failed while generating a key")
	}
	return k, nil
}

// zero wipes the private scalar buffer. Best effort, and honest about it: it
// removes the copy this package holds for the longest time; the Go runtime gives
// no guarantee about the short-lived copies inside crypto/ecdsa or made by the
// garbage collector. The defence in depth is that the key is never written
// anywhere except the operator's encrypted export.
func (r *RootKey) zero() {
	wipe(r.scalar)
	r.scalar = nil
}

// Zeroed reports whether the key has been wiped.
func (r *RootKey) Zeroed() bool { return r.scalar == nil }

// ExportEncrypted returns the root key as a PEM blob encrypted under
// passphrase. It is the only form in which this package lets a root key leave
// memory. It does not zero the key; SignIssuerAndZero does.
func (r *RootKey) ExportEncrypted(passphrase []byte) ([]byte, error) {
	key, err := r.signer()
	if err != nil {
		return nil, err
	}
	if len(passphrase) < MinPassphraseLen {
		return nil, newError(ProblemPassphraseTooShort, nil, nil,
			"the root key passphrase is too short: use at least %d characters", MinPassphraseLen)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, newError(ProblemSealFailed, err, nil, "the root key could not be encoded for export")
	}
	defer wipe(pkcs8)

	header := make([]byte, headerLen)
	copy(header, exportMagic)
	header[4], header[5] = exportVersion, kdfPBKDF2SHA256
	binary.BigEndian.PutUint32(header[6:10], ExportKDFIterations)
	if _, err := rand.Read(header[10:]); err != nil { // salt, then nonce
		return nil, newError(ProblemSealFailed, err, nil, "the system random source failed while encrypting the root key")
	}
	aead, err := aeadFor(passphrase, header[10:10+saltLen], ExportKDFIterations)
	if err != nil {
		return nil, err
	}
	sealed := aead.Seal(nil, header[10+saltLen:], pkcs8, header)
	return pem.EncodeToMemory(&pem.Block{Type: exportPEMType, Bytes: append(header, sealed...)}), nil
}

func aeadFor(passphrase, salt []byte, iter int) (cipher.AEAD, error) {
	pw := string(passphrase) // crypto/pbkdf2 takes a string; the copy cannot be wiped (best effort)
	k, err := pbkdf2.Key(sha256.New, pw, salt, iter, 32)
	if err != nil {
		return nil, newError(ProblemSealFailed, err, nil, "the passphrase could not be turned into a key")
	}
	defer wipe(k)
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, newError(ProblemSealFailed, err, nil, "the cipher could not be set up")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, newError(ProblemSealFailed, err, nil, "the cipher could not be set up")
	}
	return aead, nil
}

// OpenRootKeyExport decrypts an export blob with passphrase and returns the
// root, for re-issuing the issuer (`admin tls reissue-issuer --root-key`). The
// key must belong to rootCertDER; the result is again an in-memory RootKey with
// no accessor for the key.
func OpenRootKeyExport(blob, passphrase, rootCertDER []byte) (*RootKey, error) {
	cert, err := parseDER("root certificate", rootCertDER)
	if err != nil {
		return nil, err
	}
	scalar, pub, err := decryptExport(blob, passphrase)
	if err != nil {
		return nil, err
	}
	certPub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !certPub.Equal(pub) {
		wipe(scalar)
		return nil, newError(ProblemRootKeyMismatch, nil, nil, "this root key export belongs to a different root certificate")
	}
	return &RootKey{cert: cert, certDER: append([]byte(nil), rootCertDER...), scalar: scalar}, nil
}

// VerifyRootKeyExport is the read-back check of ADR-126 2.3: decrypt blob with
// passphrase, confirm it is the key of rootCertDER, and wipe it again. The
// caller runs it on the bytes it read back from the removable media.
func VerifyRootKeyExport(blob, passphrase, rootCertDER []byte) error {
	r, err := OpenRootKeyExport(blob, passphrase, rootCertDER)
	if err != nil {
		return err
	}
	r.zero()
	return nil
}

// decryptExport returns the root scalar and its public key.
func decryptExport(blob, passphrase []byte) ([]byte, *ecdsa.PublicKey, error) {
	malformed := func(why string) error {
		return newError(ProblemExportMalformed, nil, nil, "the root key export is not readable: %s", why)
	}
	block, rest := pem.Decode(blob)
	if block == nil || block.Type != exportPEMType || len(block.Headers) != 0 {
		return nil, nil, malformed("it is not a Keyorix root key export file")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, nil, malformed("unexpected data after the export")
	}
	body := block.Bytes
	if len(body) < headerLen+16 || string(body[:4]) != exportMagic {
		return nil, nil, malformed("it is truncated or damaged")
	}
	if body[4] != exportVersion || body[5] != kdfPBKDF2SHA256 {
		return nil, nil, malformed("it was written by a different version of Keyorix")
	}
	iter := int(binary.BigEndian.Uint32(body[6:10]))
	if iter < ExportKDFIterations || iter > maxKDFIterations {
		return nil, nil, malformed("its key-derivation cost is outside the accepted range")
	}
	if len(passphrase) < MinPassphraseLen {
		return nil, nil, newError(ProblemPassphraseTooShort, nil, nil,
			"the root key passphrase is too short: use at least %d characters", MinPassphraseLen)
	}
	aead, err := aeadFor(passphrase, body[10:10+saltLen], iter)
	if err != nil {
		return nil, nil, err
	}
	pkcs8, err := aead.Open(nil, body[10+saltLen:headerLen], body[headerLen:], body[:headerLen])
	if err != nil {
		return nil, nil, newError(ProblemPassphraseWrong, err, nil,
			"the root key export could not be decrypted: the passphrase is wrong or the file is damaged")
	}
	defer wipe(pkcs8)
	parsed, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return nil, nil, newError(ProblemExportMalformed, err, nil, "the decrypted root key is not a valid key")
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, nil, newError(ProblemExportMalformed, nil, nil, "the decrypted root key is not an ECDSA P-256 key")
	}
	scalar, err := key.Bytes()
	if err != nil {
		return nil, nil, newError(ProblemExportMalformed, err, nil, "the decrypted root key is not a valid key")
	}
	return scalar, &key.PublicKey, nil
}
