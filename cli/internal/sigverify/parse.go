package sigverify

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"time"
)

// The JSON shapes below are the protobuf-JSON encodings of the Sigstore bundle
// (dev.sigstore.bundle.v1.Bundle) and trusted root (dev.sigstore.trustedroot.v1.TrustedRoot)
// as cosign and the public-good TUF repository write them: camelCase names, bytes as
// standard base64, int64 as decimal strings. Only the fields a check reads are decoded;
// a field a check needs that is absent stays zero and that check refuses.

type jsonBundle struct {
	MediaType            string `json:"mediaType"`
	VerificationMaterial struct {
		Certificate *struct {
			RawBytes []byte `json:"rawBytes"`
		} `json:"certificate"`
		X509CertificateChain *struct {
			Certificates []struct {
				RawBytes []byte `json:"rawBytes"`
			} `json:"certificates"`
		} `json:"x509CertificateChain"`
		PublicKey   json.RawMessage `json:"publicKey"`
		TlogEntries []jsonTlogEntry `json:"tlogEntries"`
	} `json:"verificationMaterial"`
	MessageSignature *struct {
		MessageDigest *struct {
			Algorithm string `json:"algorithm"`
			Digest    []byte `json:"digest"`
		} `json:"messageDigest"`
		Signature []byte `json:"signature"`
	} `json:"messageSignature"`
	DSSEEnvelope json.RawMessage `json:"dsseEnvelope"`
}

type jsonTlogEntry struct {
	LogIndex int64 `json:"logIndex,string"`
	LogID    struct {
		KeyID []byte `json:"keyId"`
	} `json:"logId"`
	KindVersion struct {
		Kind    string `json:"kind"`
		Version string `json:"version"`
	} `json:"kindVersion"`
	IntegratedTime   int64 `json:"integratedTime,string"`
	InclusionPromise *struct {
		SignedEntryTimestamp []byte `json:"signedEntryTimestamp"`
	} `json:"inclusionPromise"`
	InclusionProof *struct {
		LogIndex   int64    `json:"logIndex,string"`
		RootHash   []byte   `json:"rootHash"`
		TreeSize   int64    `json:"treeSize,string"`
		Hashes     [][]byte `json:"hashes"`
		Checkpoint *struct {
			Envelope string `json:"envelope"`
		} `json:"checkpoint"`
	} `json:"inclusionProof"`
	CanonicalizedBody []byte `json:"canonicalizedBody"`
}

type jsonValidFor struct {
	Start *time.Time `json:"start"`
	End   *time.Time `json:"end"`
}

type jsonLog struct {
	BaseURL   string `json:"baseUrl"`
	PublicKey struct {
		RawBytes   []byte       `json:"rawBytes"`
		KeyDetails string       `json:"keyDetails"`
		ValidFor   jsonValidFor `json:"validFor"`
	} `json:"publicKey"`
	LogID struct {
		KeyID []byte `json:"keyId"`
	} `json:"logId"`
}

type jsonTrustedRoot struct {
	MediaType              string    `json:"mediaType"`
	Tlogs                  []jsonLog `json:"tlogs"`
	CTlogs                 []jsonLog `json:"ctlogs"`
	CertificateAuthorities []struct {
		URI       string `json:"uri"`
		CertChain struct {
			Certificates []struct {
				RawBytes []byte `json:"rawBytes"`
			} `json:"certificates"`
		} `json:"certChain"`
		ValidFor jsonValidFor `json:"validFor"`
	} `json:"certificateAuthorities"`
}

// window is a validity period; a zero end is open.
type window struct{ start, end time.Time }

func (w window) contains(t time.Time) bool {
	return !t.Before(w.start) && (w.end.IsZero() || !t.After(w.end))
}

func (w window) String() string {
	s, e := "(no start)", "open"
	if !w.start.IsZero() {
		s = w.start.UTC().Format(time.RFC3339)
	}
	if !w.end.IsZero() {
		e = w.end.UTC().Format(time.RFC3339)
	}
	return s + " to " + e
}

func toWindow(v jsonValidFor) window {
	var w window
	if v.Start != nil {
		w.start = *v.Start
	}
	if v.End != nil {
		w.end = *v.End
	}
	return w
}

// logKey is a Rekor or CT log from the trusted root. key is nil when the log uses a key
// type this verifier does not support (the public-good root also lists Rekor v2's Ed25519
// log); a bundle from such a log is refused, other logs in the root stay usable.
type logKey struct {
	baseURL  string
	key      *ecdsa.PublicKey
	details  string
	validFor window
}

type fulcioCA struct {
	uri           string
	root          *x509.Certificate
	intermediates []*x509.Certificate
	validFor      window
}

type trustedRoot struct {
	cas    []fulcioCA
	tlogs  map[[sha256.Size]byte]logKey
	ctlogs map[[sha256.Size]byte]logKey
}

type parsedBundle struct {
	leaf      *x509.Certificate
	digestAlg string
	digest    []byte
	signature []byte
	entries   []jsonTlogEntry
}

// Media types of the protobuf bundle versions this verifier reads. v0.3 is what cosign
// sign-blob --new-bundle-format writes.
var bundleMediaTypes = map[string]bool{
	"application/vnd.dev.sigstore.bundle+json;version=0.1": true,
	"application/vnd.dev.sigstore.bundle+json;version=0.2": true,
	"application/vnd.dev.sigstore.bundle+json;version=0.3": true,
	"application/vnd.dev.sigstore.bundle.v0.3+json":        true,
}

func parseBundle(data []byte) (*parsedBundle, error) {
	var jb jsonBundle
	if err := json.Unmarshal(data, &jb); err != nil {
		return nil, fail(ReasonBundleInvalid, err, "bundle is not a Sigstore bundle: %v", err)
	}
	if !bundleMediaTypes[jb.MediaType] {
		return nil, fail(ReasonBundleInvalid, nil, "bundle media type %q is not a supported Sigstore bundle version", jb.MediaType)
	}
	vm := jb.VerificationMaterial
	var der []byte
	switch {
	case vm.Certificate != nil:
		der = vm.Certificate.RawBytes
	case vm.X509CertificateChain != nil && len(vm.X509CertificateChain.Certificates) > 0:
		der = vm.X509CertificateChain.Certificates[0].RawBytes
	case len(vm.PublicKey) > 0:
		return nil, fail(ReasonBundleInvalid, nil, "bundle is signed with a bare key, not a Sigstore (Fulcio) certificate")
	}
	if len(der) == 0 {
		return nil, fail(ReasonBundleInvalid, nil, "bundle has no signing certificate")
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fail(ReasonBundleInvalid, err, "bundle signing certificate: %v", err)
	}
	if jb.MessageSignature == nil {
		if len(jb.DSSEEnvelope) > 0 {
			return nil, fail(ReasonBundleInvalid, nil, "bundle holds an attestation (DSSE envelope), not a signature over a file")
		}
		return nil, fail(ReasonBundleInvalid, nil, "bundle has no message signature")
	}
	pb := &parsedBundle{leaf: leaf, signature: jb.MessageSignature.Signature, entries: vm.TlogEntries}
	if md := jb.MessageSignature.MessageDigest; md != nil {
		pb.digestAlg, pb.digest = md.Algorithm, md.Digest
	}
	return pb, nil
}

func parseTrustedRoot(data []byte) (*trustedRoot, error) {
	var jr jsonTrustedRoot
	if err := json.Unmarshal(data, &jr); err != nil {
		return nil, fail(ReasonRootInvalid, err, "trusted root is not a Sigstore trusted root: %v", err)
	}
	tr := &trustedRoot{tlogs: map[[sha256.Size]byte]logKey{}, ctlogs: map[[sha256.Size]byte]logKey{}}
	for i, ca := range jr.CertificateAuthorities {
		certs := ca.CertChain.Certificates
		if len(certs) == 0 {
			return nil, fail(ReasonRootInvalid, nil, "trusted root certificate authority %d has an empty chain", i)
		}
		f := fulcioCA{uri: ca.URI, validFor: toWindow(ca.ValidFor)}
		for j, c := range certs {
			cert, err := x509.ParseCertificate(c.RawBytes)
			if err != nil {
				return nil, fail(ReasonRootInvalid, err, "trusted root certificate authority %d, certificate %d: %v", i, j, err)
			}
			// The chain runs from the CA closest to the leaf to the self-signed root.
			if j == len(certs)-1 {
				f.root = cert
			} else {
				f.intermediates = append(f.intermediates, cert)
			}
		}
		tr.cas = append(tr.cas, f)
	}
	for _, set := range []struct {
		logs []jsonLog
		dst  map[[sha256.Size]byte]logKey
		what string
	}{{jr.Tlogs, tr.tlogs, "transparency log"}, {jr.CTlogs, tr.ctlogs, "CT log"}} {
		for i, l := range set.logs {
			if len(l.LogID.KeyID) != sha256.Size {
				return nil, fail(ReasonRootInvalid, nil, "trusted root %s %d has a log id of %d bytes, not %d", set.what, i, len(l.LogID.KeyID), sha256.Size)
			}
			lk := logKey{baseURL: l.BaseURL, details: l.PublicKey.KeyDetails, validFor: toWindow(l.PublicKey.ValidFor)}
			if l.PublicKey.KeyDetails == "PKIX_ECDSA_P256_SHA_256" {
				pub, err := x509.ParsePKIXPublicKey(l.PublicKey.RawBytes)
				if err != nil {
					return nil, fail(ReasonRootInvalid, err, "trusted root %s %d (%s) key: %v", set.what, i, l.BaseURL, err)
				}
				ec, ok := pub.(*ecdsa.PublicKey)
				if !ok || ec.Curve != elliptic.P256() {
					return nil, fail(ReasonRootInvalid, nil, "trusted root %s %d (%s) says ECDSA P-256 but holds another key type", set.what, i, l.BaseURL)
				}
				lk.key = ec
			}
			set.dst[[sha256.Size]byte(l.LogID.KeyID)] = lk
		}
	}
	if len(tr.cas) == 0 || len(tr.tlogs) == 0 || len(tr.ctlogs) == 0 {
		return nil, fail(ReasonRootInvalid, nil, "trusted root lists no Fulcio certificate authority, no transparency log or no CT log")
	}
	return tr, nil
}

func describeKey(lk logKey) string {
	return fmt.Sprintf("%s (%s)", lk.baseURL, lk.details)
}
