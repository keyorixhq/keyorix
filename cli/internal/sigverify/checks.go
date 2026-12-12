package sigverify

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// state is one verification: the parsed inputs and what earlier checks established.
type state struct {
	digest         [sha256.Size]byte // SHA-256 of the file the operator holds
	root           *trustedRoot
	bundle         *parsedBundle
	policy         Policy
	entry          jsonTlogEntry // the single tlog entry; zero if the bundle has none or several
	integratedTime time.Time
}

// check is one required property. Verify runs every check in checks; none is optional.
type check struct {
	name string
	fn   func(*state) *Error
}

// checks is the full list, in order. Tests run it with one check removed to prove that
// each negative case is refused by its own check (and accepted without it).
var checks = []check{
	{"tlog-entry", checkTlogEntry},
	{"set", checkSET},
	{"chain", checkChain},
	{"identity", checkIdentity},
	{"issuer", checkIssuer},
	{"sct", checkSCT},
	{"artifact", checkArtifact},
	{"tlog-body", checkTlogBody},
	{"inclusion-proof", checkInclusionProof},
	{"checkpoint", checkCheckpoint},
}

var (
	oidSAN      = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidIssuerV1 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}
	oidIssuerV2 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
	oidSCTList  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}
)

// tlogKey returns the trusted-root key of the log that holds the entry.
func (st *state) tlogKey() (logKey, *Error) {
	lk, ok := st.root.tlogs[[sha256.Size]byte(padKeyID(st.entry.LogID.KeyID))]
	if len(st.entry.LogID.KeyID) != sha256.Size || !ok {
		return logKey{}, fail(ReasonRootStale, nil, "the trusted root does not hold the Rekor log (key id %s) that recorded the signature; it is probably older than this release. Export a current trusted root on a connected host and copy it across",
			base64.StdEncoding.EncodeToString(st.entry.LogID.KeyID))
	}
	if lk.key == nil {
		return logKey{}, fail(ReasonBundleInvalid, nil, "the bundle was logged by %s, whose key type this verifier does not support", describeKey(lk))
	}
	return lk, nil
}

func padKeyID(id []byte) []byte {
	if len(id) == sha256.Size {
		return id
	}
	return make([]byte, sha256.Size)
}

// checkTlogEntry: exactly one hashedrekord v0.0.1 entry, from a log the trusted root holds,
// with an integrated time.
func checkTlogEntry(st *state) *Error {
	switch n := len(st.bundle.entries); {
	case n == 0:
		return fail(ReasonNoTlogEntry, nil, "bundle has no transparency-log (Rekor) entry, so the signing time and publication cannot be checked")
	case n > 1:
		return fail(ReasonBundleInvalid, nil, "bundle has %d transparency-log entries; a release signature has exactly one", n)
	}
	kv := st.entry.KindVersion
	if kv.Kind != "hashedrekord" || kv.Version != "0.0.1" {
		return fail(ReasonBundleInvalid, nil, "transparency-log entry is %q version %q, not a hashedrekord 0.0.1 entry", kv.Kind, kv.Version)
	}
	if st.entry.IntegratedTime <= 0 || st.entry.LogIndex < 0 {
		return fail(ReasonBundleInvalid, nil, "transparency-log entry has no integrated time or a negative log index")
	}
	_, err := st.tlogKey()
	return err
}

// checkSET: the log's signed entry timestamp over (body, integrated time, log id, log
// index), with a log key valid at the integrated time. It is what makes the integrated
// time, used by the certificate checks, trustworthy.
func checkSET(st *state) *Error {
	lk, err := st.tlogKey()
	if err != nil {
		return err
	}
	if st.entry.InclusionPromise == nil || len(st.entry.InclusionPromise.SignedEntryTimestamp) == 0 {
		return fail(ReasonSET, nil, "transparency-log entry has no signed entry timestamp, so its integrated time cannot be trusted")
	}
	if lk.validFor.start.IsZero() || !lk.validFor.contains(st.integratedTime) {
		return fail(ReasonSET, nil, "Rekor log key %s is valid %s, not at the entry's integrated time %s", lk.baseURL, lk.validFor, st.integratedTime.Format(time.RFC3339))
	}
	// RFC 8785 canonical JSON of the four fields: keys sorted, no whitespace. The body is
	// base64 and the log id hex, so neither needs escaping.
	payload := `{"body":"` + base64.StdEncoding.EncodeToString(st.entry.CanonicalizedBody) +
		`","integratedTime":` + strconv.FormatInt(st.entry.IntegratedTime, 10) +
		`,"logID":"` + hex.EncodeToString(st.entry.LogID.KeyID) +
		`","logIndex":` + strconv.FormatInt(st.entry.LogIndex, 10) + `}`
	h := sha256.Sum256([]byte(payload))
	if !ecdsa.VerifyASN1(lk.key, h[:], st.entry.InclusionPromise.SignedEntryTimestamp) {
		return fail(ReasonSET, nil, "signed entry timestamp does not verify with the key of Rekor log %s", lk.baseURL)
	}
	return nil
}

// checkChain: the leaf chains to a Fulcio CA of the trusted root that was valid at the
// integrated time, with every certificate valid at that time and the code-signing EKU.
func checkChain(st *state) *Error {
	leaf, t := st.bundle.leaf, st.integratedTime
	signed := false
	var firstErr error
	for _, ca := range st.root.cas {
		if issuerIn(leaf, ca) == nil {
			continue
		}
		signed = true
		if !ca.validFor.contains(t) {
			if firstErr == nil {
				firstErr = fmt.Errorf("certificate authority %s is trusted %s, not at %s", ca.uri, ca.validFor, t.Format(time.RFC3339))
			}
			continue
		}
		roots, inter := x509.NewCertPool(), x509.NewCertPool()
		roots.AddCert(ca.root)
		for _, c := range ca.intermediates {
			inter.AddCert(c)
		}
		_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: t,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}})
		if err == nil {
			return nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if !signed {
		e := fail(ReasonRootStale, nil, "the trusted root does not hold the certificate authority that issued the signing certificate (issued %s); it is probably older than this release. Export a current trusted root on a connected host and copy it across",
			leaf.NotBefore.UTC().Format(time.RFC3339))
		e.Detail = append(e.Detail, "Validity windows in the trusted root:")
		for _, ca := range st.root.cas {
			e.Detail = append(e.Detail, fmt.Sprintf("  Fulcio CA %s: %s", ca.uri, ca.validFor))
		}
		return e
	}
	var ce x509.CertificateInvalidError
	if errors.As(firstErr, &ce) && ce.Cert == leaf {
		switch ce.Reason {
		case x509.Expired:
			return fail(ReasonCertTime, firstErr, "signing certificate was valid %s to %s, but the signature was logged at %s",
				leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339), t.Format(time.RFC3339))
		case x509.IncompatibleUsage:
			return fail(ReasonEKU, firstErr, "signing certificate is not issued for code signing (extended key usage)")
		}
	}
	return fail(ReasonChain, firstErr, "signing certificate does not chain to a trusted Fulcio CA at %s: %v", t.Format(time.RFC3339), firstErr)
}

// issuerIn returns the certificate of ca whose key signed leaf, or nil.
func issuerIn(leaf *x509.Certificate, ca fulcioCA) *x509.Certificate {
	for _, c := range append(append([]*x509.Certificate{}, ca.intermediates...), ca.root) {
		if c != nil && bytes.Equal(leaf.RawIssuer, c.RawSubject) && leaf.CheckSignatureFrom(c) == nil {
			return c
		}
	}
	return nil
}

func extension(c *x509.Certificate, oid asn1.ObjectIdentifier) ([]byte, bool) {
	for _, e := range c.Extensions {
		if e.Id.Equal(oid) {
			return e.Value, true
		}
	}
	return nil, false
}

// checkIdentity: the certificate names exactly one subject (an email or URI SAN) and it is
// the required identity, byte for byte: no prefix, case folding, URI normalisation or regex.
func checkIdentity(st *state) *Error {
	san, err := soleSAN(st.bundle.leaf)
	if err != nil {
		return fail(ReasonIdentity, err, "signing certificate identity: %v; required %q", err, st.policy.Identity)
	}
	if san != st.policy.Identity {
		return fail(ReasonIdentity, nil, "signed by %q, not by the required identity %q", san, st.policy.Identity)
	}
	return nil
}

func soleSAN(c *x509.Certificate) (string, error) {
	raw, ok := extension(c, oidSAN)
	if !ok {
		return "", errors.New("no subject alternative name")
	}
	var seq asn1.RawValue
	if rest, err := asn1.Unmarshal(raw, &seq); err != nil || len(rest) > 0 || seq.Tag != asn1.TagSequence {
		return "", errors.New("malformed subject alternative name")
	}
	var names []asn1.RawValue
	for b := seq.Bytes; len(b) > 0; {
		var n asn1.RawValue
		var err error
		if b, err = asn1.Unmarshal(b, &n); err != nil {
			return "", errors.New("malformed subject alternative name")
		}
		names = append(names, n)
	}
	if len(names) != 1 {
		return "", fmt.Errorf("%d subject alternative names, a Sigstore signing certificate has exactly one", len(names))
	}
	n := names[0]
	// rfc822Name [1] and uniformResourceIdentifier [6], both IA5String, implicitly tagged.
	if n.Class != asn1.ClassContextSpecific || n.IsCompound || (n.Tag != 1 && n.Tag != 6) {
		return "", fmt.Errorf("subject alternative name is of type [%d], not an email or URI", n.Tag)
	}
	return string(n.Bytes), nil
}

// checkIssuer: every OIDC-issuer extension present (1.3.6.1.4.1.57264.1.1 raw, .1.8 a DER
// UTF8String) equals the required issuer byte for byte, and at least one is present.
func checkIssuer(st *state) *Error {
	leaf, want := st.bundle.leaf, st.policy.Issuer
	found := false
	if v, ok := extension(leaf, oidIssuerV1); ok {
		found = true
		if string(v) != want {
			return fail(ReasonIssuer, nil, "certificate OIDC issuer is %q, not the required %q", v, want)
		}
	}
	if v, ok := extension(leaf, oidIssuerV2); ok {
		found = true
		var s string
		if rest, err := asn1.UnmarshalWithParams(v, &s, "utf8"); err != nil || len(rest) > 0 {
			return fail(ReasonIssuer, err, "certificate OIDC issuer extension is malformed")
		}
		if s != want {
			return fail(ReasonIssuer, nil, "certificate OIDC issuer is %q, not the required %q", s, want)
		}
	}
	if !found {
		return fail(ReasonIssuer, nil, "signing certificate names no OIDC issuer; required %q", want)
	}
	return nil
}

// checkArtifact: the bundle signs the file the operator holds: its SHA-256 digest is the
// file's, and the ECDSA P-256 signature over that digest verifies with the leaf key.
func checkArtifact(st *state) *Error {
	b := st.bundle
	if b.digestAlg != "SHA2_256" || len(b.digest) != sha256.Size {
		return fail(ReasonArtifactMismatch, nil, "bundle records no SHA-256 digest of the signed file (algorithm %q)", b.digestAlg)
	}
	if !bytes.Equal(b.digest, st.digest[:]) {
		return fail(ReasonArtifactMismatch, nil, "bundle signs a different file: its digest is sha256:%x, the file is sha256:%x (changed after signing, or the bundle belongs to another file)", b.digest, st.digest[:])
	}
	pub, ok := b.leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return fail(ReasonSignature, nil, "signing certificate key is not ECDSA P-256")
	}
	if !ecdsa.VerifyASN1(pub, st.digest[:], b.signature) {
		return fail(ReasonSignature, nil, "signature in the bundle does not verify with the signing certificate's key")
	}
	return nil
}

// hashedrekord is the Rekor entry body: what the log recorded as signed.
type hashedrekord struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Spec       struct {
		Data struct {
			Hash struct {
				Algorithm string `json:"algorithm"`
				Value     string `json:"value"`
			} `json:"hash"`
		} `json:"data"`
		Signature struct {
			Content   []byte `json:"content"`
			PublicKey struct {
				Content []byte `json:"content"`
			} `json:"publicKey"`
		} `json:"signature"`
	} `json:"spec"`
}

// checkTlogBody: the Rekor entry records this bundle's digest, signature and certificate.
func checkTlogBody(st *state) *Error {
	var hr hashedrekord
	if err := json.Unmarshal(st.entry.CanonicalizedBody, &hr); err != nil {
		return fail(ReasonTlogBody, err, "transparency-log entry body is not a hashedrekord: %v", err)
	}
	if hr.Kind != "hashedrekord" || hr.APIVersion != "0.0.1" {
		return fail(ReasonTlogBody, nil, "transparency-log entry body is %q %q, not hashedrekord 0.0.1", hr.Kind, hr.APIVersion)
	}
	if hr.Spec.Data.Hash.Algorithm != "sha256" || hr.Spec.Data.Hash.Value != hex.EncodeToString(st.bundle.digest) || len(st.bundle.digest) == 0 {
		return fail(ReasonTlogBody, nil, "transparency-log entry records digest %s:%s, the bundle %x", hr.Spec.Data.Hash.Algorithm, hr.Spec.Data.Hash.Value, st.bundle.digest)
	}
	if !bytes.Equal(hr.Spec.Signature.Content, st.bundle.signature) {
		return fail(ReasonTlogBody, nil, "transparency-log entry records a different signature than the bundle")
	}
	blk, rest := pem.Decode(hr.Spec.Signature.PublicKey.Content)
	if blk == nil || blk.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) > 0 || !bytes.Equal(blk.Bytes, st.bundle.leaf.Raw) {
		return fail(ReasonTlogBody, nil, "transparency-log entry records a different signing certificate than the bundle")
	}
	return nil
}
