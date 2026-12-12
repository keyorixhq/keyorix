// Package sigtest builds Sigstore bundles and trusted roots for tests, with the Go standard
// library only: a test Fulcio CA (root and intermediate), a test CT log that issues an
// embedded SCT, and a test Rekor log with a Merkle tree, signed entry timestamp, inclusion
// proof and signed checkpoint. The output is the protobuf-JSON that cosign writes, so the
// same fixture can be fed to sigverify and to sigstore-go (crosscheck module).
//
// Test-only: nothing in the CLI imports it, so it is not linked into the binary.
package sigtest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"strconv"
	"time"
)

// Default identity of a fixture: the keyorix release workflow for v1.2.3.
const (
	DefaultSAN    = "https://github.com/keyorixhq/keyorix/.github/workflows/release.yml@refs/tags/v1.2.3"
	DefaultIssuer = "https://token.actions.githubusercontent.com"
)

// BaseTime is the leaf certificate's NotBefore in every default fixture.
var BaseTime = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

// Options shape one fixture. The zero value of each field means the default (a bundle
// sigverify and sigstore-go both accept); each non-default field breaks one property.
type Options struct {
	Artifact []byte
	SANs     []string // URI SANs (default: one, DefaultSAN)
	EmailSAN bool     // encode SANs as rfc822Name instead of URI
	Issuer   string   // both OIDC issuer extensions (default DefaultIssuer)
	EKU      []x509.ExtKeyUsage
	// Validity of the leaf, starting at BaseTime (default 10 minutes, as Fulcio issues).
	Validity time.Duration
	// IntegratedTime offset from BaseTime (default 1 minute).
	IntegratedAfter time.Duration

	NoSCT                bool // leaf without the embedded SCT list
	SCTFromUntrustedLog  bool // SCT signed by a CT log key the trusted root does not hold
	SignWithOtherKey     bool // artifact signed by a key other than the leaf's (logged as such)
	LogOtherSignature    bool // Rekor body records a second, also valid, signature, not the bundle's
	CheckpointByOtherKey bool // checkpoint signed by a key other than the Rekor log's
	SETByOtherKey        bool // SET signed by a key other than the Rekor log's
	UntrustedCA          bool // trusted root lists a different Fulcio CA than the issuer

	TreeSize  int // default 7
	LeafIndex int // default 5
}

// Fixture is one artifact with its bundle and trusted root. Bundle and Root are exported
// so a test can break one field before marshalling.
type Fixture struct {
	Artifact []byte
	Bundle   Bundle
	Root     TrustedRoot
	Leaf     *x509.Certificate
}

// BundleJSON and RootJSON marshal the (possibly mutated) fixture.
func (f *Fixture) BundleJSON() []byte { return mustJSON(f.Bundle) }
func (f *Fixture) RootJSON() []byte   { return mustJSON(f.Root) }

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// Bundle is dev.sigstore.bundle.v1.Bundle (v0.3) in protobuf-JSON.
type Bundle struct {
	MediaType            string               `json:"mediaType"`
	VerificationMaterial VerificationMaterial `json:"verificationMaterial"`
	MessageSignature     *MessageSignature    `json:"messageSignature,omitempty"`
}

type VerificationMaterial struct {
	Certificate *RawBytes   `json:"certificate,omitempty"`
	TlogEntries []TlogEntry `json:"tlogEntries"`
}

type RawBytes struct {
	RawBytes []byte `json:"rawBytes"`
}

type MessageSignature struct {
	MessageDigest *MessageDigest `json:"messageDigest,omitempty"`
	Signature     []byte         `json:"signature"`
}

type MessageDigest struct {
	Algorithm string `json:"algorithm"`
	Digest    []byte `json:"digest"`
}

type KeyID struct {
	KeyID []byte `json:"keyId"`
}

type KindVersion struct {
	Kind    string `json:"kind"`
	Version string `json:"version"`
}

type TlogEntry struct {
	LogIndex          int64             `json:"logIndex,string"`
	LogID             KeyID             `json:"logId"`
	KindVersion       KindVersion       `json:"kindVersion"`
	IntegratedTime    int64             `json:"integratedTime,string"`
	InclusionPromise  *InclusionPromise `json:"inclusionPromise,omitempty"`
	InclusionProof    *InclusionProof   `json:"inclusionProof,omitempty"`
	CanonicalizedBody []byte            `json:"canonicalizedBody"`
}

type InclusionPromise struct {
	SignedEntryTimestamp []byte `json:"signedEntryTimestamp"`
}

type InclusionProof struct {
	LogIndex   int64       `json:"logIndex,string"`
	RootHash   []byte      `json:"rootHash"`
	TreeSize   int64       `json:"treeSize,string"`
	Hashes     [][]byte    `json:"hashes"`
	Checkpoint *Checkpoint `json:"checkpoint,omitempty"`
}

type Checkpoint struct {
	Envelope string `json:"envelope"`
}

// TrustedRoot is dev.sigstore.trustedroot.v1.TrustedRoot in protobuf-JSON.
type TrustedRoot struct {
	MediaType              string `json:"mediaType"`
	Tlogs                  []Log  `json:"tlogs"`
	CertificateAuthorities []CA   `json:"certificateAuthorities"`
	Ctlogs                 []Log  `json:"ctlogs"`
}

type Log struct {
	BaseURL       string    `json:"baseUrl"`
	HashAlgorithm string    `json:"hashAlgorithm"`
	PublicKey     PublicKey `json:"publicKey"`
	LogID         KeyID     `json:"logId"`
}

type PublicKey struct {
	RawBytes   []byte   `json:"rawBytes"`
	KeyDetails string   `json:"keyDetails"`
	ValidFor   ValidFor `json:"validFor"`
}

type ValidFor struct {
	Start time.Time  `json:"start"`
	End   *time.Time `json:"end,omitempty"`
}

type CA struct {
	Subject   Subject   `json:"subject"`
	URI       string    `json:"uri"`
	CertChain CertChain `json:"certChain"`
	ValidFor  ValidFor  `json:"validFor"`
}

type Subject struct {
	Organization string `json:"organization"`
	CommonName   string `json:"commonName"`
}

type CertChain struct {
	Certificates []RawBytes `json:"certificates"`
}

var (
	oidSAN      = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidIssuerV1 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}
	oidIssuerV2 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
	oidSCTList  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}
)

func key(c elliptic.Curve) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		panic(err)
	}
	return n
}

func keyID(pub *ecdsa.PublicKey) ([]byte, []byte) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		panic(err)
	}
	id := sha256.Sum256(der)
	return der, id[:]
}

type ca struct {
	root, inter       *x509.Certificate
	rootKey, interKey *ecdsa.PrivateKey
}

func newCA(name string, notBefore time.Time) (*ca, error) {
	c := &ca{rootKey: key(elliptic.P384()), interKey: key(elliptic.P384())}
	rootT := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{Organization: []string{"sigtest"}, CommonName: name + "-root"},
		NotBefore: notBefore, NotAfter: notBefore.AddDate(10, 0, 0),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true, MaxPathLen: 1,
	}
	der, err := x509.CreateCertificate(rand.Reader, rootT, rootT, &c.rootKey.PublicKey, c.rootKey)
	if err != nil {
		return nil, err
	}
	if c.root, err = x509.ParseCertificate(der); err != nil {
		return nil, err
	}
	interT := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{Organization: []string{"sigtest"}, CommonName: name + "-intermediate"},
		NotBefore: notBefore, NotAfter: notBefore.AddDate(5, 0, 0),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		BasicConstraintsValid: true, IsCA: true, MaxPathLen: 0, MaxPathLenZero: true,
	}
	if der, err = x509.CreateCertificate(rand.Reader, interT, c.root, &c.interKey.PublicKey, c.rootKey); err != nil {
		return nil, err
	}
	c.inter, err = x509.ParseCertificate(der)
	return c, err
}

// Build makes a fixture.
func Build(o Options) (*Fixture, error) {
	if o.Artifact == nil {
		o.Artifact = []byte("0123abcd  keyorix_1.2.3_linux_amd64.tar.gz\n")
	}
	if o.SANs == nil {
		o.SANs = []string{DefaultSAN}
	}
	if o.Issuer == "" {
		o.Issuer = DefaultIssuer
	}
	if o.EKU == nil {
		o.EKU = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	}
	if o.Validity == 0 {
		o.Validity = 10 * time.Minute
	}
	if o.IntegratedAfter == 0 {
		o.IntegratedAfter = time.Minute
	}
	if o.TreeSize == 0 {
		o.TreeSize, o.LeafIndex = 7, 5
	}
	trustStart := BaseTime.Add(-24 * time.Hour)

	fulcio, err := newCA("fulcio", trustStart)
	if err != nil {
		return nil, err
	}
	listedCA := fulcio
	if o.UntrustedCA {
		if listedCA, err = newCA("other", trustStart); err != nil {
			return nil, err
		}
	}
	ctKey, rekorKey := key(elliptic.P256()), key(elliptic.P256())
	leafKey := key(elliptic.P256())

	// Leaf certificate: first without the SCT list (the precertificate TBS the CT log
	// signs), then with it, appended last so removing it gives the signed TBS back.
	san, err := sanExtension(o.SANs, o.EmailSAN)
	if err != nil {
		return nil, err
	}
	issuerV2, err := asn1.MarshalWithParams(o.Issuer, "utf8")
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(), NotBefore: BaseTime, NotAfter: BaseTime.Add(o.Validity),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: o.EKU,
		ExtraExtensions: []pkix.Extension{
			{Id: oidSAN, Critical: true, Value: san},
			{Id: oidIssuerV1, Value: []byte(o.Issuer)},
			{Id: oidIssuerV2, Value: issuerV2},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, fulcio.inter, &leafKey.PublicKey, fulcio.interKey)
	if err != nil {
		return nil, err
	}
	pre, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	if !o.NoSCT {
		signer := ctKey
		if o.SCTFromUntrustedLog {
			signer = key(elliptic.P256())
		}
		list, err := sctList(signer, fulcio.inter, pre.RawTBSCertificate, BaseTime.Add(time.Second))
		if err != nil {
			return nil, err
		}
		tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, pkix.Extension{Id: oidSCTList, Value: list})
		if der, err = x509.CreateCertificate(rand.Reader, tmpl, fulcio.inter, &leafKey.PublicKey, fulcio.interKey); err != nil {
			return nil, err
		}
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}

	digest := sha256.Sum256(o.Artifact)
	sigKey := leafKey
	if o.SignWithOtherKey {
		sigKey = key(elliptic.P256())
	}
	sig, err := ecdsa.SignASN1(rand.Reader, sigKey, digest[:])
	if err != nil {
		return nil, err
	}

	loggedSig := sig
	if o.LogOtherSignature {
		if loggedSig, err = ecdsa.SignASN1(rand.Reader, sigKey, digest[:]); err != nil {
			return nil, err
		}
	}

	// Rekor entry, tree, SET and checkpoint.
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	body := []byte(`{"apiVersion":"0.0.1","kind":"hashedrekord","spec":{"data":{"hash":{"algorithm":"sha256","value":"` +
		hex.EncodeToString(digest[:]) + `"}},"signature":{"content":"` + base64.StdEncoding.EncodeToString(loggedSig) +
		`","publicKey":{"content":"` + base64.StdEncoding.EncodeToString(certPEM) + `"}}}}`)
	leaves := make([][]byte, o.TreeSize)
	for i := range leaves {
		if i == o.LeafIndex {
			leaves[i] = leafHash(body)
			continue
		}
		leaves[i] = leafHash(fmt.Appendf(nil, "other entry %d", i))
	}
	rootHash := mth(leaves)
	path := auditPath(o.LeafIndex, leaves)

	rekorDER, rekorID := keyID(&rekorKey.PublicKey)
	integrated := BaseTime.Add(o.IntegratedAfter).Unix()
	globalIndex := int64(o.LeafIndex) + 1000 // a sharded log: global index != tree index
	setPayload := `{"body":"` + base64.StdEncoding.EncodeToString(body) + `","integratedTime":` + strconv.FormatInt(integrated, 10) +
		`,"logID":"` + hex.EncodeToString(rekorID) + `","logIndex":` + strconv.FormatInt(globalIndex, 10) + `}`
	setKey := rekorKey
	if o.SETByOtherKey {
		setKey = key(elliptic.P256())
	}
	set, err := signSHA256(setKey, []byte(setPayload))
	if err != nil {
		return nil, err
	}
	cpKey := rekorKey
	if o.CheckpointByOtherKey {
		cpKey = key(elliptic.P256())
	}
	envelope, err := checkpoint(cpKey, &rekorKey.PublicKey, int64(o.TreeSize), rootHash)
	if err != nil {
		return nil, err
	}

	f := &Fixture{Artifact: o.Artifact, Leaf: leaf}
	f.Bundle = Bundle{
		MediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
		VerificationMaterial: VerificationMaterial{
			Certificate: &RawBytes{RawBytes: leaf.Raw},
			TlogEntries: []TlogEntry{{
				LogIndex: globalIndex, LogID: KeyID{rekorID},
				KindVersion:      KindVersion{"hashedrekord", "0.0.1"},
				IntegratedTime:   integrated,
				InclusionPromise: &InclusionPromise{SignedEntryTimestamp: set},
				InclusionProof: &InclusionProof{LogIndex: int64(o.LeafIndex), RootHash: rootHash, TreeSize: int64(o.TreeSize),
					Hashes: path, Checkpoint: &Checkpoint{Envelope: envelope}},
				CanonicalizedBody: body,
			}},
		},
		MessageSignature: &MessageSignature{MessageDigest: &MessageDigest{Algorithm: "SHA2_256", Digest: digest[:]}, Signature: sig},
	}
	ctDER, ctID := keyID(&ctKey.PublicKey)
	f.Root = TrustedRoot{
		MediaType: "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
		Tlogs: []Log{{BaseURL: "https://rekor.sigtest.invalid", HashAlgorithm: "SHA2_256",
			PublicKey: PublicKey{RawBytes: rekorDER, KeyDetails: "PKIX_ECDSA_P256_SHA_256", ValidFor: ValidFor{Start: trustStart}},
			LogID:     KeyID{rekorID}}},
		CertificateAuthorities: []CA{{
			Subject: Subject{Organization: "sigtest", CommonName: "fulcio"}, URI: "https://fulcio.sigtest.invalid",
			CertChain: CertChain{Certificates: []RawBytes{{listedCA.inter.Raw}, {listedCA.root.Raw}}},
			ValidFor:  ValidFor{Start: trustStart},
		}},
		Ctlogs: []Log{{BaseURL: "https://ctfe.sigtest.invalid", HashAlgorithm: "SHA2_256",
			PublicKey: PublicKey{RawBytes: ctDER, KeyDetails: "PKIX_ECDSA_P256_SHA_256", ValidFor: ValidFor{Start: trustStart}},
			LogID:     KeyID{ctID}}},
	}
	return f, nil
}

func signSHA256(k *ecdsa.PrivateKey, msg []byte) ([]byte, error) {
	h := sha256.Sum256(msg)
	return ecdsa.SignASN1(rand.Reader, k, h[:])
}

func sanExtension(names []string, email bool) ([]byte, error) {
	tag := 6
	if email {
		tag = 1
	}
	var b []byte
	for _, n := range names {
		gn, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, Bytes: []byte(n)})
		if err != nil {
			return nil, err
		}
		b = append(b, gn...)
	}
	return asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: b})
}

// sctList returns the DER extension value holding one RFC 6962 v1 SCT over the
// precertificate entry (issuer key hash, TBS).
func sctList(logKey *ecdsa.PrivateKey, issuer *x509.Certificate, tbs []byte, at time.Time) ([]byte, error) {
	_, logID := keyID(&logKey.PublicKey)
	ts := uint64(at.UnixMilli())
	ikh := sha256.Sum256(issuer.RawSubjectPublicKeyInfo)
	var signed []byte
	signed = append(signed, 0, 0)
	signed = binary.BigEndian.AppendUint64(signed, ts)
	signed = append(signed, 0, 1)
	signed = append(signed, ikh[:]...)
	signed = append(signed, byte(len(tbs)>>16), byte(len(tbs)>>8), byte(len(tbs))) // #nosec G115 -- test fixture TBS is a few hundred bytes
	signed = append(signed, tbs...)
	signed = append(signed, 0, 0) // no extensions
	sig, err := signSHA256(logKey, signed)
	if err != nil {
		return nil, err
	}
	var s []byte
	s = append(s, 0)
	s = append(s, logID...)
	s = binary.BigEndian.AppendUint64(s, ts)
	s = append(s, 0, 0, 4, 3)                              // no extensions; sha256, ecdsa
	s = binary.BigEndian.AppendUint16(s, uint16(len(sig))) // #nosec G115 -- an ECDSA signature is under 100 bytes
	s = append(s, sig...)
	var list []byte
	list = binary.BigEndian.AppendUint16(list, uint16(len(s)+2)) // #nosec G115 -- one fixture SCT, under 200 bytes
	list = binary.BigEndian.AppendUint16(list, uint16(len(s)))   // #nosec G115 -- one fixture SCT, under 200 bytes
	list = append(list, s...)
	return asn1.Marshal(list)
}

func checkpoint(signer *ecdsa.PrivateKey, logPub *ecdsa.PublicKey, size int64, root []byte) (string, error) {
	note := "rekor.sigtest.invalid - 4242\n" + strconv.FormatInt(size, 10) + "\n" + base64.StdEncoding.EncodeToString(root) + "\n"
	sig, err := signSHA256(signer, []byte(note))
	if err != nil {
		return "", err
	}
	// The key hint names the log key whichever key signed, so a wrong signer shows up as
	// a bad signature rather than as an unknown key.
	der, _ := keyID(logPub)
	hint := sha256.Sum256(der)
	return note + "\n— rekor.sigtest.invalid " + base64.StdEncoding.EncodeToString(append(hint[:4:4], sig...)) + "\n", nil
}

func leafHash(b []byte) []byte {
	h := sha256.Sum256(append([]byte{0}, b...))
	return h[:]
}

func nodeHash(l, r []byte) []byte {
	h := sha256.Sum256(bytes.Join([][]byte{{1}, l, r}, nil))
	return h[:]
}

func split(n int) int {
	k := 1
	for k<<1 < n {
		k <<= 1
	}
	return k
}

// mth is the RFC 6962 Merkle tree hash over leaf hashes.
func mth(l [][]byte) []byte {
	if len(l) == 1 {
		return l[0]
	}
	k := split(len(l))
	return nodeHash(mth(l[:k]), mth(l[k:]))
}

// auditPath is RFC 6962 PATH(m, D[n]) over leaf hashes.
func auditPath(m int, l [][]byte) [][]byte {
	if len(l) <= 1 {
		return nil
	}
	k := split(len(l))
	if m < k {
		return append(auditPath(m, l[:k]), mth(l[k:]))
	}
	return append(auditPath(m-k, l[k:]), mth(l[:k]))
}
