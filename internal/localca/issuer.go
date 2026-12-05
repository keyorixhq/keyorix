package localca

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"time"
)

// Sealer encrypts a small secret for storage. The caller adapts the server's
// encryption service (DEK) to it (ADR-126 2.3 "Key protection at rest"); the
// aad binds the ciphertext to its row. The package never sees the DEK and never
// stores a key any other way.
type Sealer interface {
	Seal(plaintext, aad []byte) ([]byte, error)
	Open(sealed, aad []byte) ([]byte, error)
}

// Issuer holds the issuer certificate and key in memory and signs leaves. Its
// key is reachable only through IssueLeaf and Seal.
type Issuer struct {
	cert    *x509.Certificate
	certDER []byte
	rootDER []byte
	key     *ecdsa.PrivateKey
	names   Names
}

// CertDER returns the issuer certificate (public).
func (i *Issuer) CertDER() []byte { return append([]byte(nil), i.certDER...) }

// RootDER returns the root certificate (public).
func (i *Issuer) RootDER() []byte { return append([]byte(nil), i.rootDER...) }

// Names returns the names this issuer issues for.
func (i *Issuer) Names() Names { return i.names }

// CAParams is the input of CreateCA.
type CAParams struct {
	Names []string
	// Lifetime is the root's and issuer's lifetime; 0 means DefaultCALifetime.
	Lifetime time.Duration
	// Mode is RootKeyExport (the zero value, the default) or RootKeyDiscard.
	Mode RootKeyMode
	// Passphrase encrypts the root key export. Required (MinPassphraseLen bytes)
	// for RootKeyExport; ignored for RootKeyDiscard. Never a command-line
	// argument: the caller reads it from a TTY, the environment or a 0600 file.
	Passphrase Secret
	// Clock and BuildDate feed the plausible-clock rule.
	Clock     Clock
	BuildDate string
}

// NewCA is the result of CreateCA.
type NewCA struct {
	RootCertDER   []byte
	IssuerCertDER []byte
	// RootKeyExport is the encrypted root key (PEM) to write to the operator's
	// removable media; nil in RootKeyDiscard mode. The caller must write it,
	// read it back and pass the bytes it read to VerifyRootKeyExport before it
	// commits the CA; on any failure it discards this whole result and no CA
	// exists (fail closed). The root key itself is already wiped.
	RootKeyExport []byte
	// Issuer signs leaves; persist it with Issuer.Seal.
	Issuer *Issuer
}

// CreateCA creates a root and an issuer for p.Names: the root key exists in
// memory only until the issuer is signed, then it is wiped; in export mode it
// first leaves as a passphrase-encrypted blob, which is decrypted again here as
// a self-check. Nothing is written anywhere.
func CreateCA(p CAParams) (*NewCA, error) {
	if _, err := ParseNames(p.Names); err != nil {
		return nil, err
	}
	if p.Mode == RootKeyExport && len(p.Passphrase) < MinPassphraseLen {
		return nil, newError(ProblemPassphraseTooShort, nil, nil,
			"root_key is export, which needs a passphrase of at least %d characters (set one, or set root_key: discard)", MinPassphraseLen)
	}
	o := VerifyOptions{Names: p.Names, Now: p.Clock, BuildDate: p.BuildDate}
	root, err := NewRoot(p.Names, p.Lifetime, o)
	if err != nil {
		return nil, err
	}
	defer root.zero()

	var export []byte
	if p.Mode == RootKeyExport {
		if export, err = root.ExportEncrypted(p.Passphrase); err != nil {
			return nil, err
		}
		if err := VerifyRootKeyExport(export, p.Passphrase, root.certDER); err != nil {
			return nil, err
		}
	}
	issuerKey, err := newKey()
	if err != nil {
		return nil, err
	}
	issuerDER, err := root.SignIssuerAndZero(&issuerKey.PublicKey, o)
	if err != nil {
		return nil, err
	}
	iss, err := newIssuer(issuerKey, issuerDER, root.certDER, o)
	if err != nil {
		return nil, err
	}
	return &NewCA{RootCertDER: root.CertDER(), IssuerCertDER: issuerDER, RootKeyExport: export, Issuer: iss}, nil
}

// SignIssuerAndZero signs an issuer certificate for pub (names from o.Names,
// which must equal the root's own constraints) and wipes the root key, whether
// or not signing succeeded: a root key is never kept for a retry. The issuer
// lives until the root does and no longer (ADR-126 2.3).
func (r *RootKey) SignIssuerAndZero(pub *ecdsa.PublicKey, o VerifyOptions) ([]byte, error) {
	defer r.zero()
	key, err := r.signer()
	if err != nil {
		return nil, err
	}
	names, err := ParseNames(o.Names)
	if err != nil {
		return nil, err
	}
	now, err := o.checkClock()
	if err != nil {
		return nil, err
	}
	if err := checkCAConstraintsEqual(r.cert, names); err != nil {
		return nil, err
	}
	remaining := r.cert.NotAfter.Sub(now)
	if remaining <= 0 {
		return nil, newError(ProblemExpired, nil, nil, "the root certificate has expired: a new root is needed (`admin tls rotate-ca`)")
	}
	tmpl, err := IssuerTemplate(o.Names, now, remaining)
	if err != nil {
		return nil, err
	}
	if tmpl.NotBefore.Before(r.cert.NotBefore) {
		tmpl.NotBefore = r.cert.NotBefore
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, r.cert, pub, key)
	if err != nil {
		return nil, newError(ProblemKeyGeneration, err, nil, "the issuer certificate could not be signed")
	}
	return der, nil
}

// ReissueIssuer makes a new issuer under an existing root: a fresh issuer key,
// signed by root (from OpenRootKeyExport) for o.Names, which must equal the
// root's own constraints. The root key is wiped whether or not it succeeds
// (`admin tls reissue-issuer --root-key`, ADR-126 2.3): the root and every
// client's trust in it stay, the old issuer key is no longer needed.
func ReissueIssuer(root *RootKey, o VerifyOptions) (*Issuer, error) {
	defer root.zero()
	key, err := newKey()
	if err != nil {
		return nil, err
	}
	der, err := root.SignIssuerAndZero(&key.PublicKey, o)
	if err != nil {
		return nil, err
	}
	return newIssuer(key, der, root.certDER, o)
}

func newIssuer(key *ecdsa.PrivateKey, issuerDER, rootDER []byte, o VerifyOptions) (*Issuer, error) {
	if err := VerifyIssuer(issuerDER, rootDER, o); err != nil {
		return nil, err
	}
	cert, err := parseDER("issuer certificate", issuerDER)
	if err != nil {
		return nil, err
	}
	if pub, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&key.PublicKey) {
		return nil, newError(ProblemIssuerInvalid, nil, nil, "the issuer key does not belong to the issuer certificate")
	}
	names, err := ParseNames(o.Names)
	if err != nil {
		return nil, err
	}
	return &Issuer{cert: cert, certDER: append([]byte(nil), issuerDER...), rootDER: append([]byte(nil), rootDER...), key: key, names: names}, nil
}

// Seal returns the issuer key encrypted by s, bound to aad. It is the only way
// the issuer key leaves this package.
func (i *Issuer) Seal(s Sealer, aad []byte) ([]byte, error) {
	pkcs8, err := x509.MarshalPKCS8PrivateKey(i.key)
	if err != nil {
		return nil, newError(ProblemSealFailed, err, nil, "the issuer key could not be encoded")
	}
	defer wipe(pkcs8)
	out, err := s.Seal(pkcs8, aad)
	if err != nil {
		return nil, newError(ProblemSealFailed, err, nil, "the issuer key could not be encrypted for storage")
	}
	return out, nil
}

// OpenIssuer is the inverse of Seal at start-up: decrypt the issuer key, then
// run VerifyIssuer over the stored certificates for the configured names
// (o.Names), so an issuer outside its own constraints, one that no longer
// covers the names, or one whose key does not match is refused (ADR-126 2.14).
func OpenIssuer(s Sealer, sealed, aad, issuerDER, rootDER []byte, o VerifyOptions) (*Issuer, error) {
	pkcs8, err := s.Open(sealed, aad)
	if err != nil {
		return nil, newError(ProblemOpenFailed, err, nil, "the stored issuer key could not be decrypted")
	}
	defer wipe(pkcs8)
	parsed, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return nil, newError(ProblemOpenFailed, err, nil, "the stored issuer key is not a valid key")
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, newError(ProblemOpenFailed, nil, nil, "the stored issuer key is not an ECDSA key")
	}
	return newIssuer(key, issuerDER, rootDER, o)
}

// LeafParams is the input of IssueLeaf.
type LeafParams struct {
	// Lifetime of the leaf; 0 means DefaultLeafLifetime. It is cut to the
	// issuer's own NotAfter when longer.
	Lifetime  time.Duration
	Clock     Clock
	BuildDate string
}

// Leaf is a freshly issued, already verified server certificate with its key.
// The key never leaves memory: the only way to reach it is TLSCertificate.
type Leaf struct {
	chainDER [][]byte
	cert     *x509.Certificate
	key      *ecdsa.PrivateKey

	// Serial is the hex serial number; SANs every DNS name and IP in the leaf;
	// Fingerprint the leaf's SHA-256 (for the tls.leaf_issued audit record).
	Serial      string
	SANs        []string
	NotBefore   time.Time
	NotAfter    time.Time
	Fingerprint string
}

// ChainDER is the presented chain: leaf, issuer, root (public data).
func (l *Leaf) ChainDER() [][]byte {
	out := make([][]byte, len(l.chainDER))
	for i, d := range l.chainDER {
		out[i] = append([]byte(nil), d...)
	}
	return out
}

// TLSCertificate is the certificate for a listener's GetCertificate: it holds
// the leaf key in memory and nowhere else. It sets no CurvePreferences (it is
// not a tls.Config), keeping INV-GRPC-pq-key-exchange.
func (l *Leaf) TLSCertificate() tls.Certificate {
	return tls.Certificate{Certificate: l.ChainDER(), PrivateKey: l.key, Leaf: l.cert}
}

// IssueLeaf generates a fresh key and signs a leaf for the issuer's names plus
// loopback. It refuses an implausible clock and an expired issuer, and it never
// returns a leaf that VerifyLeaf does not accept for every name.
func (i *Issuer) IssueLeaf(p LeafParams) (*Leaf, error) {
	o := VerifyOptions{Names: i.names.All(), Now: p.Clock, BuildDate: p.BuildDate}
	now, err := o.checkClock()
	if err != nil {
		return nil, err
	}
	if !now.Before(i.cert.NotAfter) {
		return nil, newError(ProblemExpired, nil, nil, "the issuer certificate has expired: the CA must be rotated (`admin tls rotate-ca`) before a new server certificate can be issued")
	}
	tmpl, err := LeafTemplate(i.names.All(), now, p.Lifetime)
	if err != nil {
		return nil, err
	}
	if tmpl.NotAfter.After(i.cert.NotAfter) {
		tmpl.NotAfter = i.cert.NotAfter
	}
	if tmpl.NotBefore.Before(i.cert.NotBefore) {
		tmpl.NotBefore = i.cert.NotBefore
	}
	key, err := newKey()
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, i.cert, &key.PublicKey, i.key)
	if err != nil {
		return nil, newError(ProblemKeyGeneration, err, nil, "the server certificate could not be signed")
	}
	chain := [][]byte{der, i.certDER, i.rootDER}
	if err := VerifyLeaf(chain, i.rootDER, o); err != nil {
		return nil, err
	}
	cert, err := parseDER("new server certificate", der)
	if err != nil {
		return nil, err
	}
	sans := append(append([]string(nil), cert.DNSNames...), ipStrings(cert)...)
	return &Leaf{
		chainDER: chain, cert: cert, key: key,
		Serial: hex.EncodeToString(cert.SerialNumber.Bytes()), SANs: sans,
		NotBefore: cert.NotBefore, NotAfter: cert.NotAfter, Fingerprint: Fingerprint(der),
	}, nil
}

func ipStrings(c *x509.Certificate) []string {
	out := make([]string, len(c.IPAddresses))
	for i, ip := range c.IPAddresses {
		out[i] = ip.String()
	}
	return out
}
